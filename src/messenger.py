###############################################################################
# CS 255
# 1/12/25
# 
# messenger.py
# ______________
# Please implement the functions below according to the assignment spec
###############################################################################
from lib import (
    gen_random_salt,
    generate_eg,
    compute_dh,
    verify_with_ecdsa,
    hmac_to_aes_key,
    hmac_to_hmac_key,
    hkdf,
    encrypt_with_gcm,
    decrypt_with_gcm,
    gov_encryption_data_str
)

class MessengerClient:
    def __init__(self, cert_authority_public_key: bytes, gov_public_key: bytes):
        """
        The certificate authority DSA public key is used to
        verify the authenticity and integrity of certificates
        of other users (see handout and receive_certificate)
        """
        # Feel free to store data as needed in the objects below
        # and modify their structure as you see fit.
        self.ca_public_key = cert_authority_public_key
        self.gov_public_key = gov_public_key
        self.conns = {}  # data for each active connection
        self.certs = {}  # certificates of other users


    def generate_certificate(self, username: str) -> dict:
        """
        Generate a certificate to be stored with the certificate authority.
        The certificate must contain the field "username".

        Inputs:
            username: str

        Returns:
            certificate: dict
        """
        if type(username) is not str or not username:
            raise ValueError("Invalid username")
        if not hasattr(self, "_identity_key_pair"):
            self._identity_key_pair = generate_eg()
            self._username = username
        elif username != self._username:
            raise ValueError("This client already has an identity")
        return {"username": username, "public": self._identity_key_pair["public"]}

        raise NotImplementedError("not implemented!")
        certificate = {}
        return certificate


    def receive_certificate(self, certificate: dict, signature: bytes) -> None:
        """
        Receive and store another user's certificate.

        Inputs:
            certificate: dict
            signature: bytes

        Returns:
            None
        """
        if type(certificate) is not dict or type(signature) is not bytes:
            raise ValueError("Tampering detected!")
        certificate = certificate.copy()
        if not verify_with_ecdsa(self.ca_public_key, str(certificate), signature):
            raise ValueError("Tampering detected!")
        username = certificate.get("username")
        public = certificate.get("public")
        if type(username) is not str or not username or type(public) is not bytes or not public:
            raise ValueError("Invalid certificate")
        if username in self.conns and public != self.certs[username]["public"]:
            raise ValueError("Cannot change the certificate key of an active session")
        self.certs[username] = {"username": username, "public": public}
        return

        raise NotImplementedError("not implemented!")


    def send_message(self, name: str, plaintext: str) -> tuple[dict, tuple[bytes, bytes]]:
        """
        Generate the message to be sent to another user.

        Inputs:
            name: str
            plaintext: str

        Returns:
            (header, ciphertext): tuple(dict, tuple(bytes, bytes))
        """
        current = self.conns.get(name)
        if current is None:
            state = self._initial_state(name)
            state["remote"] = self.certs[name]["public"]
            state["local"] = generate_eg()
            state["root"], state["send"] = self._root_step(
                state["root"], state["local"], state["remote"]
            )
        else:
            state = current.copy()

        if type(plaintext) is not str or state["ns"] >= self._MAX_CHAIN_LENGTH:
            raise ValueError("Invalid plaintext or sending chain exhausted")
        header = {
            "ratchet_public_key": state["local"]["public"],
            "receiver_iv": gen_random_salt(),
            "pn": state["pn"],
            "n": state["ns"],
        }
        state["send"], message_key = self._chain_step(state["send"])
        ciphertext = encrypt_with_gcm(message_key, plaintext, header["receiver_iv"], str(header))
        state["ns"] += 1
        self.conns[name] = state
        return header, ciphertext

        raise NotImplementedError("not implemented!")
        header = {}
        ciphertext = ""
        return header, ciphertext


    def receive_message(self, name: str, message: tuple[dict, tuple[bytes, bytes]]) -> str:
        """
        Decrypt a message received from another user.

        Inputs:
            name: str
            message: tuple(dict, tuple(bytes, bytes))

        Returns:
            plaintext: str
        """
        header, ciphertext = message
        if type(header) is not dict:
            raise ValueError("Invalid message header")
        header = header.copy()
        if set(header) != {"ratchet_public_key", "receiver_iv", "pn", "n"}:
            raise ValueError("Invalid message header")
        remote = header["ratchet_public_key"]
        iv = header["receiver_iv"]
        if type(remote) is not bytes or not remote or type(iv) is not bytes or len(iv) != 16:
            raise ValueError("Invalid ratchet key or IV")
        for field in ("pn", "n"):
            if type(header[field]) is not int or not 0 <= header[field] <= self._MAX_CHAIN_LENGTH:
                raise ValueError("Invalid message counter")
        if (type(ciphertext) not in (tuple, list) or len(ciphertext) != 2
                or any(type(part) is not bytes for part in ciphertext) or len(ciphertext[1]) != 16):
            raise ValueError("Invalid ciphertext")

        # Only the candidate state changes until the header and ciphertext authenticate.
        current = self.conns.get(name)
        state = self._initial_state(name) if current is None else current.copy()
        new_chain = remote != state["remote"]
        if new_chain:
            if header["pn"] != state["nr"] or header["n"] != 0:
                raise ValueError("Missing or out-of-order message")
            state["root"], state["recv"] = self._root_step(state["root"], state["local"], remote)
            state["nr"] = 0
        if header["n"] != state["nr"] or state["nr"] >= self._MAX_CHAIN_LENGTH:
            raise ValueError("Unexpected message number")
        state["recv"], message_key = self._chain_step(state["recv"])
        plaintext = decrypt_with_gcm(message_key, ciphertext, iv, str(header))

        if new_chain:
            state["remote"] = remote
            state["local"] = generate_eg()
            state["root"], state["send"] = self._root_step(state["root"], state["local"], remote)
            state["pn"], state["ns"] = state["ns"], 0
        state["nr"] += 1
        self.conns[name] = state
        return plaintext

        raise NotImplementedError("not implemented!")
        header, ciphertext = message
        plaintext = ""
        return plaintext

    # Internal helpers for the in-order endpoint-only protocol.
    _MAX_CHAIN_LENGTH = (1 << 64) - 1

    def _initial_state(self, name: str) -> dict:
        if not hasattr(self, "_identity_key_pair") or name not in self.certs:
            raise ValueError("Both clients need certificates before starting a session")
        if name == self._username:
            raise ValueError("Cannot start a session with the local identity")
        local = self._identity_key_pair
        return {
            "local": local,
            "remote": None,
            "root": compute_dh(local["private"], self.certs[name]["public"]),
            "send": None,
            "recv": None,
            "ns": 0,
            "nr": 0,
            "pn": 0,
        }

    @staticmethod
    def _root_step(root: bytes, local: dict, remote: bytes) -> tuple[bytes, bytes]:
        return hkdf(compute_dh(local["private"], remote), root, "lab-double-ratchet/root/v1")

    @staticmethod
    def _chain_step(chain: bytes) -> tuple[bytes, bytes]:
        if chain is None:
            raise ValueError("No active chain for this message")
        return hmac_to_hmac_key(chain, "chain-key"), hmac_to_aes_key(chain, "message-key")