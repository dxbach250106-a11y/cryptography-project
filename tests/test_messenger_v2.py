"""Tests for version 2: the government verifies the sender of every message."""

from pathlib import Path
import sys
import unittest

sys.path.append(str(Path(__file__).resolve().parents[1] / "src"))
from lib import generate_ecdsa, generate_eg, sign_with_ecdsa, gen_random_salt, encrypt_with_gcm
from messenger_v2 import SignedMessengerClient, Government


class MessengerV2Tests(unittest.TestCase):
    def setUp(self):
        ca = generate_ecdsa()
        gov_key_pair = generate_eg()
        self.gov = Government(gov_key_pair, ca["public"])
        self.users = {}
        for name in ("alice", "bob", "claire"):
            self.users[name] = SignedMessengerClient(ca["public"], gov_key_pair["public"])
        for name, client in self.users.items():
            certificate = client.generate_certificate(name)
            signature = sign_with_ecdsa(ca["private"], str(certificate))
            self.gov.receive_certificate(certificate, signature)
            for peer in self.users:
                if peer != name:
                    self.users[peer].receive_certificate(certificate, signature)

    def send(self, sender, recipient, text):
        return self.users[sender].send_message(recipient, text)

    def test_government_reads_and_verifies_a_conversation(self):
        for sender, recipient, text in [("alice", "bob", "Hi Bob"), ("bob", "alice", "Hi Alice"),
                                        ("bob", "alice", "Lunch?"), ("alice", "bob", "Yes")]:
            message = self.send(sender, recipient, text)
            self.assertEqual(self.gov.read(sender, recipient, message), text)
            self.assertEqual(self.users[recipient].receive_message(sender, message), text)

    def test_out_of_order_still_works(self):
        first, second = self.send("alice", "bob", "first"), self.send("alice", "bob", "second")
        self.assertEqual(self.users["bob"].receive_message("alice", second), "second")
        self.assertEqual(self.users["bob"].receive_message("alice", first), "first")
        self.assertEqual(self.gov.read("alice", "bob", first), "first")

    def test_tampered_message_is_rejected(self):
        header, (ciphertext, tag), signature = self.send("alice", "bob", "pay 10")
        tampered = (header, (bytes([ciphertext[0] ^ 1]) + ciphertext[1:], tag), signature)
        with self.assertRaises(ValueError):
            self.gov.read("alice", "bob", tampered)
        with self.assertRaises(ValueError):
            self.users["bob"].receive_message("alice", tampered)

    def test_forged_sender_is_rejected(self):
        # Claire sends a real message but claims Alice wrote it.
        message = self.send("claire", "bob", "I am Alice")
        with self.assertRaisesRegex(ValueError, "Invalid signature"):
            self.gov.read("alice", "bob", message)
        with self.assertRaisesRegex(ValueError, "Invalid signature"):
            self.users["bob"].receive_message("alice", message)

    def test_signature_binds_the_recipient(self):
        message = self.send("alice", "bob", "for Bob only")
        with self.assertRaisesRegex(ValueError, "Invalid signature"):
            self.gov.read("alice", "claire", message)

    def test_cheating_sender_is_caught_and_identified(self):
        # Alice's modified client gives the government a useless copy of the key.
        alice = self.users["alice"]
        def fake_copy(message_key):
            iv = gen_random_salt()
            return {"v_gov": generate_eg()["public"],
                    "c_gov": encrypt_with_gcm(gen_random_salt(32), message_key, iv), "iv_gov": iv}
        alice._encrypt_for_government = fake_copy
        message = self.send("alice", "bob", "secret plan")
        # Bob cannot check the government copy, so he still accepts the message...
        self.assertEqual(self.users["bob"].receive_message("alice", message), "secret plan")
        # ...but the government detects it and the signature proves Alice sent it.
        with self.assertRaisesRegex(ValueError, "alice signed a message the government cannot open"):
            self.gov.read("alice", "bob", message)


if __name__ == "__main__":
    unittest.main(verbosity=2)
