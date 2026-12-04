import json
import os
import re
import sys
import unittest

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

import app as web_app
import agent as agent_mod
import classical_crypto
from sandbox import DockerCryptoSandbox


class TestEchoFixAndProxy(unittest.TestCase):
    def setUp(self):
        self.client = web_app.app.test_client()

    def test_1_normal_cipher_and_rsa_inputs(self):
        """Normal encrypted inputs must return the decoded plaintext/flag."""
        res_cls = self.client.post(
            "/api/classical",
            json={"text": "synt{grfg_synt}", "category": "Classical"},
        )
        self.assertEqual(res_cls.status_code, 200)
        d_cls = res_cls.get_json()
        self.assertEqual(d_cls.get("flag_pattern"), "flag{test_flag}")
        self.assertNotEqual(d_cls.get("decoded_result"), "synt{grfg_synt}")

        res_rsa = self.client.post(
            "/api/rsa",
            json={"text": "N = 3233\ne = 17\nc = 2790", "category": "RSA"},
        )
        self.assertEqual(res_rsa.status_code, 200)
        d_rsa = res_rsa.get_json()
        self.assertEqual(d_rsa.get("status"), "solved")
        self.assertEqual(d_rsa.get("flag"), "A")

    def test_2_edge_case_no_identity_xor_echo_and_sandbox_imports(self):
        """Plaintext edge case must never return input via XOR 0x00 or stdout echo, and sandbox imports project modules."""
        raw_text = "hello security log test"
        res = self.client.post("/api/classical", json={"text": raw_text})
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertNotEqual(data.get("decoded_result"), raw_text)
        for cand in data.get("all_decoded_results", []):
            self.assertNotEqual((cand.get("decrypted") or "").strip(), raw_text)

        # Verify sandbox PYTHONPATH resolves local modules (fixes ModuleNotFoundError)
        sb = DockerCryptoSandbox(timeout=10)
        sb_res = sb.execute(
            "from verification_engine import extract_flag\n"
            "from classical_crypto import caesar_decrypt\n"
            "print(extract_flag('flag{sandbox_import_ok}'))\n",
            is_sage=False,
        )
        self.assertEqual(sb_res["exit_code"], 0, msg=sb_res.get("stderr"))
        self.assertEqual(sb_res["stdout"].strip(), "flag{sandbox_import_ok}")

    def test_3_extra_fields_echo_guard_and_cloudflare_proxy(self):
        """Extra fields (category, attack, nc_target, bounty_url) must be propagated cleanly and proxy CSRF must work."""
        raw_input = "hello security log test"
        wrapped = (
            "[Category Hint: RSA]\n"
            "[Attack Hint: Wiener Continued Fractions]\n"
            f"{raw_input}\n"
            "[Remote Netcat Target: chall.local:1337]\n"
            "[Vulnerability Audit URL: https://example.com]"
        )
        state = {
            "challenge": wrapped,
            "raw_challenge": raw_input,
            "nc_target": "chall.local:1337",
            "bounty_url": "https://example.com",
            "category": "RSA",
            "attack_hypothesis": "Wiener Continued Fractions",
            "is_sage": False,
            "generated_code": f"print({raw_input!r})",
            "extracted_parameters": {},
            "iteration": 0,
            "max_retries": 4,
            "job_id": "test_job_echo_guard",
        }
        # Even if generated script prints raw_input without hint lines, agent must reject echo
        exec_out = agent_mod.execute_in_docker(state)
        self.assertIsNone(exec_out["decoded_result"])
        self.assertIsNone(exec_out["captured_flag"])

        # Simulate Cloudflare Tunnel X-Forwarded-* headers + Origin validation + extra fields on /solve
        proxy_headers = {
            "X-Forwarded-Proto": "https",
            "X-Forwarded-Host": "demo.trycloudflare.com",
            "Origin": "https://demo.trycloudflare.com",
        }
        r_home = self.client.get("/", headers=proxy_headers)
        self.assertEqual(r_home.status_code, 200)
        set_cookie = r_home.headers.get("Set-Cookie", "")
        self.assertIn("SameSite=Lax", set_cookie)
        self.assertIn("Secure", set_cookie)

        csrf = re.search(r'name="csrf-token" content="([^"]+)"', r_home.data.decode("utf-8")).group(1)
        r_solve = self.client.post(
            "/solve",
            data={
                "csrf_token": csrf,
                "challenge": "synt{grfg_synt}",
                "category": "Classical",
                "attack": "Caesar Cipher Brute Force",
                "nc_target": "chall.local:1337",
                "bounty_url": "https://example.com",
            },
            headers={**proxy_headers, "X-CSRF-Token": csrf},
        )
        self.assertEqual(r_solve.status_code, 200)
        self.assertIn("no-store", r_solve.headers.get("Cache-Control", ""))
        job_id = r_solve.get_json()["job_id"]

        # Read SSE stream result
        r_stream = self.client.get(f"/stream/{job_id}", headers=proxy_headers)
        self.assertEqual(r_stream.status_code, 200)
        payloads = []
        for line in r_stream.data.decode("utf-8", errors="replace").splitlines():
            if line.startswith("data: "):
                msg = json.loads(line[6:])
                if msg.get("type") == "result":
                    payloads.append(msg)
        self.assertEqual(len(payloads), 1)
        self.assertEqual(payloads[0]["decoded_result"], "flag{test_flag}")
        self.assertEqual(payloads[0]["category"], "Classical")
        self.assertEqual(payloads[0]["attack"], "Caesar Cipher Brute Force")


if __name__ == "__main__":
    unittest.main(verbosity=2)
