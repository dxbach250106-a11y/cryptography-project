###############################################################################
# CS 255
# 1/12/25
#
# messenger.py
# ______________
# Double Ratchet messenger with government access (sections 3.1-3.4)
# and support for lost, late or out-of-order messages (bonus 4.1).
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

HEADER_FIELDS = {"ratchet_public_key", "receiver_iv", "pn", "n", "v_gov", "c_gov", "iv_gov"}
MAX_CHAIN_LENGTH = (1 << 64) - 1
# Most message keys kept per contact for late messages, so storage stays bounded (rule 3.4).
MAX_SKIP = 100


class MessengerClient:
    def __init__(self, cert_authority_public_key: bytes, gov_public_key: bytes):
        self.ca_public_key = cert_authority_public_key
        self.gov_public_key = gov_public_key
        self.conns = {}  # ratchet state for each contact
        self.certs = {}  # verified certificates of other users

    def generate_certificate(self, username: str) -> dict:
        """Create this client's ElGamal identity key pair; return the certificate."""
        if type(username) is not str or not username:
            raise ValueError("Invalid username")
        if not hasattr(self, "_identity_key_pair"):
            self._identity_key_pair = generate_eg()
            self._username = username
        elif username != self._username:
            raise ValueError("This client already has an identity")
        return {"username": username, "public": self._identity_key_pair["public"]}

    def receive_certificate(self, certificate: dict, signature: bytes) -> None:
        """Store another user's certificate after checking the CA signature."""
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

    def send_message(self, name: str, plaintext: str) -> tuple[dict, tuple[bytes, bytes]]:
        """Encrypt plaintext for `name`; return (header, ciphertext)."""
        if type(plaintext) is not str:
            raise ValueError("Invalid plaintext")
        current = self.conns.get(name)
        state = self._start_as_sender(name) if current is None else self._copy(current)
        if state["ns"] >= MAX_CHAIN_LENGTH:
            raise ValueError("Sending chain exhausted")

        state["send"], message_key = self._chain_step(state["send"])
        header = {
            "ratchet_public_key": state["local"]["public"],
            "receiver_iv": gen_random_salt(),
            "pn": state["pn"],
            "n": state["ns"],
            **self._encrypt_for_government(message_key),
        }
        # The whole header, government fields included, is the authenticated data.
        ciphertext = encrypt_with_gcm(message_key, plaintext, header["receiver_iv"], str(header))
        state["ns"] += 1
        self.conns[name] = state
        return header, ciphertext

    def receive_message(self, name: str, message: tuple[dict, tuple[bytes, bytes]]) -> str:
        """Decrypt a message from `name`; raise if it was changed or replayed."""
        header, ciphertext = self._check_message(message)
        # Work on a copy: it replaces the stored state only if the message authenticates.
        current = self.conns.get(name)
        state = self._initial_state(name) if current is None else self._copy(current)
        remote, n = header["ratchet_public_key"], header["n"]

        # Bonus 4.1: a late message uses the key saved when it was skipped.
        message_key = state["skipped"].pop((remote, n), None)
        if message_key is None:
            if remote != state["remote"]:
                self._skip_keys(state, header["pn"])  # save keys still missing on the old chain
                self._dh_ratchet(state, remote)
            self._skip_keys(state, n)  # save keys of messages that have not arrived yet
            state["recv"], message_key = self._chain_step(state["recv"])
            state["nr"] += 1

        plaintext = decrypt_with_gcm(message_key, ciphertext, header["receiver_iv"], str(header))
        self.conns[name] = state
        return plaintext

    # ----- Government access (section 3.3) -----

    def _encrypt_for_government(self, message_key: bytes) -> dict:
        """Encrypt mk so that only the government key g^dG can recover it."""
        ephemeral = generate_eg()  # new pair (r, g^r) for every message
        shared = compute_dh(ephemeral["private"], self.gov_public_key)  # g^(r*dG)
        gov_key = hmac_to_aes_key(shared, gov_encryption_data_str)
        iv_gov = gen_random_salt()
        return {
            "v_gov": ephemeral["public"],
            "c_gov": encrypt_with_gcm(gov_key, message_key, iv_gov),
            "iv_gov": iv_gov,
        }

    # ----- Double Ratchet helpers -----

    def _initial_state(self, name: str) -> dict:
        if not hasattr(self, "_identity_key_pair") or name not in self.certs:
            raise ValueError("Both clients need certificates before starting a session")
        if name == self._username:
            raise ValueError("Cannot start a session with the local identity")
        local = self._identity_key_pair
        return {
            "local": local,  # the receiver's first ratchet key is its certificate key
            "remote": None,
            "root": compute_dh(local["private"], self.certs[name]["public"]),  # rk0 = g^(sA*sB)
            "send": None,
            "recv": None,
            "ns": 0,
            "nr": 0,
            "pn": 0,
            "skipped": {},  # (ratchet public key, n) -> message key, at most MAX_SKIP entries
        }

    def _start_as_sender(self, name: str) -> dict:
        state = self._initial_state(name)
        state["remote"] = self.certs[name]["public"]
        state["local"] = generate_eg()
        state["root"], state["send"] = self._root_step(state["root"], state["local"], state["remote"])
        return state

    def _dh_ratchet(self, state: dict, remote: bytes) -> None:
        """New peer ratchet key: one root step to receive, then a new key pair to send."""
        state["pn"], state["ns"], state["nr"] = state["ns"], 0, 0
        state["remote"] = remote
        state["root"], state["recv"] = self._root_step(state["root"], state["local"], remote)
        state["local"] = generate_eg()
        state["root"], state["send"] = self._root_step(state["root"], state["local"], remote)

    def _skip_keys(self, state: dict, until: int) -> None:
        """Advance the receiving chain to message `until`, saving the skipped keys."""
        if until < state["nr"]:
            raise ValueError("Replayed or unknown message")
        if until - state["nr"] + len(state["skipped"]) > MAX_SKIP:
            raise ValueError("Too many skipped messages")
        while state["nr"] < until:
            state["recv"], message_key = self._chain_step(state["recv"])
            state["skipped"][(state["remote"], state["nr"])] = message_key
            state["nr"] += 1

    @staticmethod
    def _copy(state: dict) -> dict:
        return {**state, "skipped": dict(state["skipped"])}

    @staticmethod
    def _check_message(message) -> tuple[dict, tuple[bytes, bytes]]:
        """Reject malformed input before any key is derived."""
        if type(message) not in (tuple, list) or len(message) != 2:
            raise ValueError("Invalid message")
        header, ciphertext = message
        if type(header) is not dict or set(header) != HEADER_FIELDS:
            raise ValueError("Invalid message header")
        header = header.copy()
        remote, iv = header["ratchet_public_key"], header["receiver_iv"]
        if type(remote) is not bytes or not remote or type(iv) is not bytes or len(iv) != 16:
            raise ValueError("Invalid ratchet key or IV")
        for field in ("pn", "n"):
            if type(header[field]) is not int or not 0 <= header[field] <= MAX_CHAIN_LENGTH:
                raise ValueError("Invalid message counter")
        if (type(ciphertext) not in (tuple, list) or len(ciphertext) != 2
                or any(type(part) is not bytes for part in ciphertext) or len(ciphertext[1]) != 16):
            raise ValueError("Invalid ciphertext")
        return header, ciphertext

    @staticmethod
    def _root_step(root: bytes, local: dict, remote: bytes) -> tuple[bytes, bytes]:
        return hkdf(compute_dh(local["private"], remote), root, "lab-double-ratchet/root/v1")

    @staticmethod
    def _chain_step(chain: bytes) -> tuple[bytes, bytes]:
        """Symmetric ratchet: (next chain key, message key)."""
        if chain is None:
            raise ValueError("No active chain for this message")
        return hmac_to_hmac_key(chain, "chain-key"), hmac_to_aes_key(chain, "message-key")
