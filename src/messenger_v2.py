###############################################################################
# messenger_v2.py
# ______________
# Version 2 (extension, not part of the lab deliverable):
# the government supervises messages and can verify who sent each one.
#
# Version 1 (messenger.py) lets the government READ every message, but it
# cannot tell WHO sent it: anyone can wrap their own message key for the
# public government key. Version 2 adds an ECDSA signature by the sender over
# (sender, recipient, header, ciphertext), using a separate signing key that
# the certificate authority certifies.
#
# Trade-off: signatures remove deniability. Anyone holding a message and the
# sender's certificate can prove that the sender wrote it.
###############################################################################
from lib import (
    generate_ecdsa,
    sign_with_ecdsa,
    verify_with_ecdsa,
    compute_dh,
    hmac_to_aes_key,
    decrypt_with_gcm,
    gov_encryption_data_str,
)
from messenger import MessengerClient


def signed_payload(sender: str, recipient: str, header: dict, ciphertext) -> str:
    """The exact data the sender signs and everybody else verifies."""
    if type(ciphertext) is list:
        ciphertext = tuple(ciphertext)
    return str((sender, recipient, header, ciphertext))


def signing_key_of(certificate: dict) -> bytes:
    sign_public = certificate.get("sign_public")
    if type(sign_public) is not bytes or not sign_public:
        raise ValueError("Certificate has no signing key")
    return sign_public


class SignedMessengerClient(MessengerClient):
    """Double Ratchet client whose messages are signed (sender to government)."""

    def __init__(self, cert_authority_public_key: bytes, gov_public_key: bytes):
        super().__init__(cert_authority_public_key, gov_public_key)
        self.sign_keys = {}  # verified signing keys of other users

    def generate_certificate(self, username: str) -> dict:
        certificate = super().generate_certificate(username)
        if not hasattr(self, "_signing_key_pair"):
            # Separate key for signatures: never reuse the ElGamal (DH) key.
            self._signing_key_pair = generate_ecdsa()
        certificate["sign_public"] = self._signing_key_pair["public"]
        return certificate

    def receive_certificate(self, certificate: dict, signature: bytes) -> None:
        if type(certificate) is not dict:
            raise ValueError("Tampering detected!")
        sign_public = signing_key_of(certificate)
        super().receive_certificate(certificate, signature)  # checks the CA signature
        self.sign_keys[certificate["username"]] = sign_public

    def send_message(self, name: str, plaintext: str) -> tuple[dict, tuple[bytes, bytes], bytes]:
        header, ciphertext = super().send_message(name, plaintext)
        signature = sign_with_ecdsa(
            self._signing_key_pair["private"],
            signed_payload(self._username, name, header, ciphertext),
        )
        return header, ciphertext, signature

    def receive_message(self, name: str, message) -> str:
        if type(message) not in (tuple, list) or len(message) != 3:
            raise ValueError("Invalid message")
        header, ciphertext, signature = message
        payload = signed_payload(name, getattr(self, "_username", None), header, ciphertext)
        if (name not in self.sign_keys or type(signature) is not bytes
                or not verify_with_ecdsa(self.sign_keys[name], payload, signature)):
            raise ValueError("Invalid signature")
        return super().receive_message(name, (header, ciphertext))


class Government:
    """Supervisor: verifies the sender of each message, then reads it."""

    def __init__(self, gov_key_pair: dict, cert_authority_public_key: bytes):
        self.key_pair = gov_key_pair
        self.ca_public_key = cert_authority_public_key
        self.sign_keys = {}  # username -> verified signing key

    def receive_certificate(self, certificate: dict, signature: bytes) -> None:
        if (type(certificate) is not dict or type(signature) is not bytes
                or not verify_with_ecdsa(self.ca_public_key, str(certificate), signature)):
            raise ValueError("Tampering detected!")
        username = certificate.get("username")
        if type(username) is not str or not username:
            raise ValueError("Invalid certificate")
        self.sign_keys[username] = signing_key_of(certificate)

    def read(self, sender: str, recipient: str, message) -> str:
        """Return the plaintext of a message that `sender` sent to `recipient`."""
        if type(message) not in (tuple, list) or len(message) != 3:
            raise ValueError("Invalid message")
        header, ciphertext, signature = message
        payload = signed_payload(sender, recipient, header, ciphertext)
        if (sender not in self.sign_keys or type(signature) is not bytes
                or not verify_with_ecdsa(self.sign_keys[sender], payload, signature)):
            raise ValueError("Invalid signature")
        # The signature proves who sent it, so a bad copy of mk is the sender's fault.
        try:
            shared = compute_dh(self.key_pair["private"], header["v_gov"])  # g^(r*dG)
            gov_key = hmac_to_aes_key(shared, gov_encryption_data_str)
            message_key = decrypt_with_gcm(gov_key, header["c_gov"], header["iv_gov"], decode_bytes=False)
            return decrypt_with_gcm(message_key, ciphertext, header["receiver_iv"], str(header))
        except (ValueError, KeyError, TypeError):
            raise ValueError(f"{sender} signed a message the government cannot open")
