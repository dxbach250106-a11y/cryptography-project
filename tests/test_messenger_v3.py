"""Tests for version 3: split, rotating, logged government access."""

from pathlib import Path
import sys
import unittest

sys.path.append(str(Path(__file__).resolve().parents[1] / "src"))
from lib import generate_ecdsa, sign_with_ecdsa, decrypt_with_gcm
from messenger_v3 import AccessLog, Authority, EscrowClient, GovernmentV3, gov_key


class MessengerV3Tests(unittest.TestCase):
    def setUp(self):
        self.ca = generate_ecdsa()
        self.log = AccessLog()
        self.authorities = [Authority(name, self.log) for name in ("court", "ombudsman", "police")]
        key_set, signature = self.publish(1)
        self.gov = GovernmentV3(self.ca["public"], self.authorities, self.log)
        self.alice = EscrowClient(self.ca["public"], key_set, signature)
        self.bob = EscrowClient(self.ca["public"], key_set, signature)
        for name, client, peer in [("alice", self.alice, self.bob), ("bob", self.bob, self.alice)]:
            certificate = client.generate_certificate(name)
            cert_signature = sign_with_ecdsa(self.ca["private"], str(certificate))
            peer.receive_certificate(certificate, cert_signature)
            self.gov.receive_certificate(certificate, cert_signature)

    def publish(self, period):
        """The authorities make new keys; the certificate authority signs the set."""
        key_set = {"period": period, "keys": {a.name: a.new_key(period) for a in self.authorities}}
        return key_set, sign_with_ecdsa(self.ca["private"], str(key_set))

    def test_lawful_read_is_logged(self):
        message = self.alice.send_message("bob", "Hi Bob")
        self.assertEqual(self.bob.receive_message("alice", message), "Hi Bob")
        self.assertEqual(self.gov.read("alice", "bob", message, reason="warrant 42"), "Hi Bob")
        self.assertEqual(self.log.entries[0][0], "warrant 42")
        self.assertTrue(self.log.verify(self.log.head))

    def test_missing_one_authority_cannot_decrypt(self):
        header, _, _ = self.alice.send_message("bob", "secret")
        request_id = self.log.add("test", header)
        court, _, police = self.authorities
        two_shares = [court.release_share(request_id, header), police.release_share(request_id, header)]
        with self.assertRaises(ValueError):
            decrypt_with_gcm(gov_key(two_shares), header["c_gov"], header["iv_gov"])

    def test_authority_refuses_request_not_in_log(self):
        header, _, _ = self.alice.send_message("bob", "secret")
        other_header, _, _ = self.alice.send_message("bob", "other")
        request_id = self.log.add("only the other message", other_header)
        with self.assertRaisesRegex(PermissionError, "not in the public log"):
            self.authorities[0].release_share(request_id, header)

    def test_reason_is_required(self):
        message = self.alice.send_message("bob", "secret")
        with self.assertRaisesRegex(PermissionError, "reason"):
            self.gov.read("alice", "bob", message)
        self.assertEqual(self.log.entries, [])

    def test_rotation_destroys_old_period(self):
        old = self.alice.send_message("bob", "period 1")
        key_set, signature = self.publish(2)
        self.alice.update_gov_keys(key_set, signature)
        for authority in self.authorities:
            authority.destroy_key(1)
        new = self.alice.send_message("bob", "period 2")
        self.assertEqual(self.bob.receive_message("alice", old), "period 1")  # Bob still reads it
        self.assertEqual(self.bob.receive_message("alice", new), "period 2")
        with self.assertRaisesRegex(PermissionError, "no key for period 1"):
            self.gov.read("alice", "bob", old, reason="too late")
        self.assertEqual(self.gov.read("alice", "bob", new, reason="warrant 43"), "period 2")

    def test_client_rejects_fake_or_old_key_sets(self):
        fake_set = {"period": 9, "keys": {"mallory": self.authorities[0].keys[1]["public"]}}
        with self.assertRaisesRegex(ValueError, "Tampering"):
            self.alice.update_gov_keys(fake_set, sign_with_ecdsa(generate_ecdsa()["private"], str(fake_set)))
        key_set, signature = self.publish(1)
        with self.assertRaisesRegex(ValueError, "not newer"):
            self.alice.update_gov_keys(key_set, signature)

    def test_edited_log_is_detected(self):
        message = self.alice.send_message("bob", "secret")
        self.gov.read("alice", "bob", message, reason="warrant 42")
        saved_head = self.log.head  # kept by an outside auditor
        self.log.entries[0] = ("nothing to see", self.log.entries[0][1])
        self.assertFalse(self.log.verify(saved_head))

    def test_forged_sender_rejected(self):
        message = self.bob.send_message("alice", "I am Alice")
        with self.assertRaisesRegex(ValueError, "Invalid signature"):
            self.gov.read("alice", "bob", message, reason="warrant 44")


if __name__ == "__main__":
    unittest.main(verbosity=2)
