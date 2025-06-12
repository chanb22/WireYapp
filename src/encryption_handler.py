# Created by Saul Chipwayambokoma on 2025-03-01.

import struct
from primitives import Primitives
import collections  # For a simple deque-based window example

"""
Makes WireGuard-based encryption functionality easier to use with simple functions for encryption and decryption.
Used by transport.py to encrypt and decrypt messages when encryption is used.
"""


class EncryptionHandler:
    REPLAY_WINDOW_SIZE = 64  # Example size

    def __init__(
        self, sending_key, receiving_key, server_sender_index, sending_nonce_counter
    ):
        self.sending_key = sending_key
        self.receiving_key = receiving_key
        self.server_sender_index = server_sender_index
        self.sending_nonce_counter = sending_nonce_counter
        self.toolbox = Primitives()

        self.highest_received_nonce = -1
        self.received_nonces_in_window = collections.deque(
            maxlen=self.REPLAY_WINDOW_SIZE
        )

    def encrypt(self, msgpack_bytes: bytes):

        if self.sending_key is None or self.server_sender_index is None:
            print("Error: Handshake not complete or keys not derived. Cannot encrypt.")
            return None
        if not isinstance(msgpack_bytes, bytes):
            print("Error: Input to encrypt must be bytes (serialized msgpack).")
            return None

        try:
            msg_type = b"\x04"
            msg_reserved = b"\x00\x00\x00"
            msg_receiver_index = self.server_sender_index

            header_part1 = msg_type + msg_reserved + msg_receiver_index

            current_nonce_int = self.sending_nonce_counter
            msg_counter_bytes = struct.pack("<Q", current_nonce_int)

            ciphertext_with_tag = self.toolbox.AEAD_encrypt(
                self.sending_key, current_nonce_int, msgpack_bytes, b""
            )

            if ciphertext_with_tag is None:
                print("Error: AEAD encryption failed for transport message.")
                return None

            transport_message = header_part1 + msg_counter_bytes + ciphertext_with_tag
            self.sending_nonce_counter += 1
            return transport_message
        except Exception as e:
            print(f"Error during transport message encryption: {e}")
            return None

    def _is_nonce_valid(self, received_nonce: int) -> bool:
        """
        Checks nonce against the replay window.
        Updates window state if nonce is new and valid.
        """
        if received_nonce > self.highest_received_nonce:

            if received_nonce in self.received_nonces_in_window:
                print(
                    f"Nonce {received_nonce} > highest {self.highest_received_nonce} but already in window? Logic error."
                )
                return False  # Should be impossible

            self.highest_received_nonce = received_nonce
            self.received_nonces_in_window.append(received_nonce)  # Add to seen
            return True
        else:
            # Nonce is older or equal to the highest seen. Check if it's within window and not a replay.

            if received_nonce <= self.highest_received_nonce - self.REPLAY_WINDOW_SIZE:
                print(
                    f"Nonce {received_nonce} is too old (highest: {self.highest_received_nonce}, window: {self.REPLAY_WINDOW_SIZE})"
                )
                return False

            if received_nonce in self.received_nonces_in_window:
                print(f"Nonce {received_nonce} is a replay within the window.")
                return False

            # It's within the window and not seen before
            self.received_nonces_in_window.append(received_nonce)
            return True

    def decrypt(self, transport_data: bytes):
        if self.receiving_key is None:
            print("Error: Handshake not complete or keys not derived. Cannot decrypt.")
            return None

        if len(transport_data) < 32:  # header(8) + counter(8) + tag(16)
            print("Transport message too short for header+counter+tag")
            return None

        msg_type = transport_data[0:1]
        if msg_type != b"\x04":
            print(f"Not a transport message type (Expected 0x04, Got {msg_type!r})")
            return None

        received_counter_bytes = transport_data[8:16]
        ciphertext_with_tag = transport_data[16:]

        try:
            received_counter_int = struct.unpack("<Q", received_counter_bytes)[0]

            # Attempt AEAD Decryption (which includes tag verification)
            plaintext_bytes = self.toolbox.AEAD_decrypt(
                self.receiving_key,
                received_counter_int,
                ciphertext_with_tag,
                b"",  # Empty associated data
            )

            if plaintext_bytes is None:

                print(
                    "Transport message decryption failed! (Likely invalid tag/key/nonce combination)"
                )
                return None

            # If decryption was successful, THEN check nonce against replay window.
            if not self._is_nonce_valid(received_counter_int):
                print(
                    f"Nonce {received_counter_int} failed replay protection check. Discarding."
                )
                return None

            # If we reach here, decryption was successful AND nonce is valid.
            print(
                f"Decrypted bytes: {plaintext_bytes!r} with nonce {received_counter_int}"
            )
            return plaintext_bytes

        except struct.error as e:
            print(f"Error unpacking counter: {e}")
            return None
        except Exception as e:
            print(f"Error during transport message decryption: {e}")
            return None
