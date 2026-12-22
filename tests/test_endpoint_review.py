"""Behavioral checks for the endpoint protocol, with government access and out-of-order support."""

from pathlib import Path
import sys
import unittest

sys.path.append(str(Path(__file__).resolve().parents[1] / 'src'))
from lib import generate_ecdsa, generate_eg, sign_with_ecdsa
from messenger import MessengerClient


def flip_first_byte(data):
    return bytes([data[0] ^ 1]) + data[1:]


class EndpointReviewTests(unittest.TestCase):
    def setUp(self):
        self.ca = generate_ecdsa()
        self.gov = generate_eg()

    def clients(self, *names):
        clients = {name: MessengerClient(self.ca['public'], self.gov['public']) for name in names}
        for name, client in clients.items():
            certificate = client.generate_certificate(name)
            signature = sign_with_ecdsa(self.ca['private'], str(certificate))
            for peer in clients:
                if peer != name:
                    clients[peer].receive_certificate(certificate, signature)
        return clients

    def deliver(self, clients, sender, recipient, text):
        packet = clients[sender].send_message(recipient, text)
        self.assertEqual(clients[recipient].receive_message(sender, packet), text)

    def test_each_peer_can_initiate_an_independent_conversation(self):
        for first, second in [('alice', 'bob'), ('bob', 'alice')]:
            with self.subTest(first=first):
                clients = self.clients('alice', 'bob')
                self.deliver(clients, first, second, '')
                self.deliver(clients, second, first, 'Chào bạn, hẹn gặp lại!')

    def test_bursts_and_repeated_direction_changes_with_interleaved_contacts(self):
        clients = self.clients('alice', 'bob', 'claire')
        for round_number in range(4):
            for index in range(3):
                self.deliver(clients, 'alice', 'bob', f'Bob {round_number}.{index}')
                self.deliver(clients, 'claire', 'alice', f'Claire {round_number}.{index}')
            self.deliver(clients, 'bob', 'alice', f'Reply from Bob {round_number}')
            self.deliver(clients, 'alice', 'claire', f'Reply to Claire {round_number}')

    def test_mutated_ciphertext_or_tag_does_not_consume_first_message(self):
        clients = self.clients('alice', 'bob')
        alice, bob = clients['alice'], clients['bob']
        header, (ciphertext, tag) = alice.send_message('bob', 'first message')
        for damaged in [(flip_first_byte(ciphertext), tag), (ciphertext, flip_first_byte(tag))]:
            with self.assertRaises(ValueError):
                bob.receive_message('alice', (header, damaged))
        self.assertEqual(bob.receive_message('alice', (header, (ciphertext, tag))), 'first message')
        self.deliver(clients, 'bob', 'alice', 'reply')

    def test_mutated_header_does_not_consume_new_chain_message(self):
        clients = self.clients('alice', 'bob')
        self.deliver(clients, 'alice', 'bob', 'start')
        alice, bob = clients['alice'], clients['bob']
        header, body = bob.send_message('alice', 'first reply')
        for damaged in [
            {**header, 'receiver_iv': flip_first_byte(header['receiver_iv'])},
            {**header, 'n': header['n'] + 1},
        ]:
            with self.assertRaises(ValueError):
                alice.receive_message('bob', (damaged, body))
        self.assertEqual(alice.receive_message('bob', (header, body)), 'first reply')
        self.deliver(clients, 'alice', 'bob', 'reply to reply')

    def test_even_same_chain_previous_count_is_authenticated(self):
        clients = self.clients('alice', 'bob')
        self.deliver(clients, 'alice', 'bob', 'start')
        alice, bob = clients['alice'], clients['bob']
        header, body = alice.send_message('bob', 'same chain')
        damaged = {**header, 'pn': header['pn'] + 1}
        with self.assertRaises(ValueError):
            bob.receive_message('alice', (damaged, body))
        self.assertEqual(bob.receive_message('alice', (header, body)), 'same chain')

    def test_replay_does_not_block_the_next_message(self):
        clients = self.clients('alice', 'bob')
        alice, bob = clients['alice'], clients['bob']
        first = alice.send_message('bob', 'first')
        self.assertEqual(bob.receive_message('alice', first), 'first')
        with self.assertRaises(ValueError):
            bob.receive_message('alice', first)
        self.deliver(clients, 'alice', 'bob', 'second')

    def test_invalid_signature_does_not_replace_accepted_certificate(self):
        clients = self.clients('alice', 'bob')
        alice, bob = clients['alice'], clients['bob']
        impostor = MessengerClient(self.ca['public'], self.gov['public'])
        invalid_replacement = impostor.generate_certificate('bob')
        good_signature = sign_with_ecdsa(self.ca['private'], str(bob.generate_certificate('bob')))
        with self.assertRaises(ValueError):
            alice.receive_certificate(invalid_replacement, good_signature)
        self.deliver(clients, 'alice', 'bob', 'using the original certificate')

    def test_out_of_order_is_accepted_and_late_message_decrypts_once(self):
        clients = self.clients('alice', 'bob')
        alice, bob = clients['alice'], clients['bob']
        self.deliver(clients, 'alice', 'bob', 'start')
        first = alice.send_message('bob', 'first queued')
        second = alice.send_message('bob', 'second queued')
        self.assertEqual(bob.receive_message('alice', second), 'second queued')
        self.assertEqual(bob.receive_message('alice', first), 'first queued')
        with self.assertRaises(ValueError):
            bob.receive_message('alice', first)