# Double Ratchet endpoint review

Baseline: `main` at `33ddee56a27afef1605325072df7d83fabfe127c`, matching
`origin/main` at review start. The tracked working tree was clean. The repository
history contains only the initial commit, so the starter comparison uses the
Stanford `proj2.zip` named in the handout, rather than a previous Git revision.

## Verification checklist

- [x] §3.1: create identities, verify certificate signatures before storage,
  and initialize either end of a conversation with one designated initiator.
- [x] §§2, 3.2, 3.4 (endpoint): separate sending and receiving chains per
  contact; certificate DH for the initial root, two root steps for a new peer
  ratchet key, and separate HMAC derivations for chain and message keys.
- [x] §§3.2, 3.4 (endpoint): new random IV per message and AES-GCM over the
  serialized header as associated data. Counters reject replay and early
  delivery; failed authentication does not commit a candidate session.
- [x] Review of storage and logging: fixed-size state and bounded counters per
  contact, no stored history of message keys, and no logging of keys or
  plaintext by the messenger. Dropping references is not memory zeroization.
- [ ] §3.3 and associated §3.2 escrow fields: explicitly out of scope. Tests
  `05` and `16` were not run, and the escrow code and tests were not edited.
- [ ] §4.1 bonus: not implemented. In test `17`, Bob receives packets 1, 2, 3;
  in test `18`, Bob also receives packets 1, 2, 3, despite a reply between
  receipt of 1 and 2. These two tests were read but not run for this review.
  The new suite actually delivers a later packet first and expects rejection,
  followed by successful delivery in order.

No change to `src/messenger.py`, `src/lib.py`, or `tests/test_messenger.py` was
needed for the reviewed behavior. Concurrent initiation of the same session
is not supported by this lab handshake; this is not Signal wire compatibility.

## Reproduce the endpoint tests

Use Linux or WSL for the original suite because its decorator uses POSIX
signals. From the repository root in that shell, using a venv outside the repo:

```sh
python3 -m venv /tmp/cryptography-project-venv
. /tmp/cryptography-project-venv/bin/activate
python -m pip install -r requirements.txt
cd tests
python -B -m unittest -v \
  test_messenger.TestFramework.test_01_import_certificate \
  test_messenger.TestFramework.test_02_gen_encrypted_message \
  test_messenger.TestFramework.test_03_receive_encrypted_message \
  test_messenger.TestFramework.test_04_conversation \
  test_messenger.TestFramework.test_06_invalid_certificates_are_rejected \
  test_messenger.TestFramework.test_07_message_replay_attack_detected \
  test_messenger.TestFramework.test_08_alice_reject_messages_not_intended_recipient \
  test_messenger.TestFramework.test_09_alice_send_bob_stream_messages_with_no_response \
  test_messenger.TestFramework.test_10_alice_send_bob_stream_messages_with_infrequent_response \
  test_messenger.TestFramework.test_11_alice_receive_multiple_certificates \
  test_messenger.TestFramework.test_12_alice_send_messages_multiple_parties \
  test_messenger.TestFramework.test_13_alice_receive_messages_multiple_parties \
  test_messenger.TestFramework.test_14_alice_initiate_convo_as_first_sender_another_as_first_receiver \
  test_messenger.TestFramework.test_15_alice_can_have_multiple_simultaneous_convos
python -B -m unittest -v test_endpoint_review
```

Actual review: the original selection passed **14/14** on Ubuntu/WSL with
Python 3.12.3 and the pinned dependencies loaded from an external directory.
The new suite passed **8/8** on Windows in an external CPython 3.13.7 venv
installed from `requirements.txt`. Both unittest runners exited with code 0;
neither selection had any failures or errors.

## Submission and benchmark

- `src/messenger.py`: verified for the in-order endpoint scope only.
- `Answers.pdf`: both pages opened and text was extracted. Questions 1–6
  cover protocol operation and assumptions; Q6 specifies the environment,
  parameters, timing method and units. The test counts and timing results
  in the PDF are the earlier run, not this review. The PDF was not rewritten.
- `Members.txt`: absent; requires confirmed names and student IDs.

Separate review measurement, run from the project root with
`python.exe -B src/question_6_code.py` in the Windows venv above (Windows 10,
CPython 3.13.7, PyCryptodome 3.20.0). The unchanged script timed each operation
once with `time.time()`; the results are not averages.

| Scheme | Generation (ms) | Signing (ms) | Verification (ms) | Signature (bytes) |
| --- | ---: | ---: | ---: | ---: |
| ECDSA P-384/SHA-384 | 2.87 | 30.74 | 6.13 | 96 |
| RSA-PSS 4096/SHA-256 | 11892.40 | 23.48 | 2.27 | 512 |

## Repository hygiene

`.gitignore` covers bytecode and common venv folders. Two cache files remain
tracked and were left untouched. To untrack them without deleting the local
copies, if desired:

```sh
git rm --cached -- src/__pycache__/lib.cpython-313.pyc src/__pycache__/messenger.cpython-313.pyc
```

The snapshot, benchmark output and runner logs are outside this repository.
The checkout was compared byte-for-byte with the pre-review snapshot. In a
separate starter comparison, all 98 original messenger lines were preserved
in order, with 118 inserted lines already present at the review baseline.