###############################################################################
# messenger_v3.py
# ______________
# Version 3 (extension, not part of the lab deliverable): government access
# rebuilt from the risks of question 5, on top of the signed client of version 2.
#
#   Risk (question 5)                      Fix in version 3
#   one master key reads everything        key split among authorities, ALL must help
#   a leaked key exposes old messages      new key every period, old keys destroyed
#   access can be misused in secret        every request goes into a public log
###############################################################################
from lib import (
    generate_eg,
    gen_random_salt,
    compute_dh,
    verify_with_ecdsa,
    hmac_to_aes_key,
    hmac_to_hmac_key,
    encrypt_with_gcm,
    decrypt_with_gcm,
    gov_encryption_data_str,
)
from messenger_v2 import SignedMessengerClient, Government, signed_payload


def gov_key(shares: list[bytes]) -> bytes:
    """AES key for c_gov: needs the piece g^(r*d_i) of EVERY authority."""
    return hmac_to_aes_key(b"".join(shares), gov_encryption_data_str)


class AccessLog:
    """Public list of access requests.

    Each entry is chained to the one before with HMAC, so an auditor who
    saved `head` notices any later edit.
    """

    def __init__(self):
        self.entries = []  # (reason, header)
        self.head = bytes(32)

    def add(self, reason: str, header: dict) -> int:
        self.entries.append((reason, str(header)))
        self.head = hmac_to_hmac_key(self.head, str(self.entries[-1]))
        return len(self.entries) - 1

    def verify(self, saved_head: bytes) -> bool:
        head = bytes(32)
        for entry in self.entries:
            head = hmac_to_hmac_key(head, str(entry))
        return head == saved_head


class Authority:
    """Holds one piece of the government key (for example: court, police)."""

    def __init__(self, name: str, log: AccessLog):
        self.name = name
        self.log = log
        self.keys = {}  # period -> key pair

    def new_key(self, period: int) -> bytes:
        self.keys[period] = generate_eg()
        return self.keys[period]["public"]

    def destroy_key(self, period: int) -> None:
        del self.keys[period]

    def release_share(self, request_id: int, header: dict) -> bytes:
        """Piece for ONE logged message, never the private key itself."""
        entries = self.log.entries
        if not 0 <= request_id < len(entries) or entries[request_id][1] != str(header):
            raise PermissionError(f"{self.name}: request is not in the public log")
        period, ephemeral_public = header["v_gov"]
        if period not in self.keys:
            raise PermissionError(f"{self.name}: no key for period {period}")
        return compute_dh(self.keys[period]["private"], ephemeral_public)


class EscrowClient(SignedMessengerClient):
    """Signed client that locks each message key for all authorities together."""

    def __init__(self, cert_authority_public_key: bytes, key_set: dict, signature: bytes):
        super().__init__(cert_authority_public_key, None)
        self.gov_keys = {"period": 0, "keys": {}}
        self.update_gov_keys(key_set, signature)

    def update_gov_keys(self, key_set: dict, signature: bytes) -> None:
        """Accept a newer key set {"period", "keys"} signed by the certificate authority."""
        if not verify_with_ecdsa(self.ca_public_key, str(key_set), signature):
            raise ValueError("Tampering detected!")
        if key_set["period"] <= self.gov_keys["period"]:
            raise ValueError("Government keys are not newer")  # no going back to old keys
        self.gov_keys = {"period": key_set["period"], "keys": dict(key_set["keys"])}

    def _encrypt_for_government(self, message_key: bytes) -> dict:
        ephemeral = generate_eg()  # new (r, g^r) per message
        keys = self.gov_keys["keys"]
        shares = [compute_dh(ephemeral["private"], keys[name]) for name in sorted(keys)]
        iv_gov = gen_random_salt()
        return {
            "v_gov": (self.gov_keys["period"], ephemeral["public"]),
            "c_gov": encrypt_with_gcm(gov_key(shares), message_key, iv_gov),
            "iv_gov": iv_gov,
        }


class GovernmentV3(Government):
    """Investigator: checks the sender, logs a reason, then asks every authority."""

    def __init__(self, cert_authority_public_key: bytes, authorities: list[Authority], log: AccessLog):
        super().__init__(None, cert_authority_public_key)
        self.authorities = sorted(authorities, key=lambda a: a.name)
        self.log = log

    def read(self, sender: str, recipient: str, message, reason: str = "") -> str:
        header, ciphertext, signature = message
        payload = signed_payload(sender, recipient, header, ciphertext)
        if sender not in self.sign_keys or not verify_with_ecdsa(self.sign_keys[sender], payload, signature):
            raise ValueError("Invalid signature")
        if not reason:
            raise PermissionError("A reason is required")
        request_id = self.log.add(reason, header)  # logged before any key is used
        shares = [a.release_share(request_id, header) for a in self.authorities]
        message_key = decrypt_with_gcm(gov_key(shares), header["c_gov"], header["iv_gov"], decode_bytes=False)
        return decrypt_with_gcm(message_key, ciphertext, header["receiver_iv"], str(header))
