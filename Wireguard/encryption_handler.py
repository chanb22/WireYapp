# Inside encryption_handler.py

import struct
from primitives import Primitives
import nacl.exceptions # Ensure this is imported if used in Primitives

class EncryptionHandler:
    def __init__(self, sending_key, receiving_key, server_sender_index, sending_nonce_counter):
        self.sending_key = sending_key
        self.receiving_key = receiving_key
        self.server_sender_index = server_sender_index
        self.sending_nonce_counter = sending_nonce_counter
        self.toolbox = Primitives()

    def encrypt(self, msgpack_bytes: bytes): # Renamed input parameter for clarity
        """
        Encrypts pre-serialized MessagePack bytes using AEAD and wraps them
        in a WireGuard transport data message (Type 4).

        Args:
            msgpack_bytes (bytes): The MessagePack serialized data to encrypt.

        Returns:
            bytes: The complete WireGuard transport message, or None on error.
        """
        if self.sending_key is None or self.server_sender_index is None:
            print("Error: Handshake not complete or keys not derived. Cannot encrypt.")
            return None
        if not isinstance(msgpack_bytes, bytes):
             print("Error: Input to encrypt must be bytes (serialized msgpack).")
             return None

        try:
            # --- Prepare WireGuard Header ---
            msg_type = b'\x04'
            msg_reserved = b'\x00\x00\x00'
            msg_receiver_index = self.server_sender_index # Use index learned from handshake

            header_part1 = msg_type + msg_reserved + msg_receiver_index

            current_nonce_int = self.sending_nonce_counter
            msg_counter_bytes = struct.pack('<Q', current_nonce_int) # 8 bytes, little-endian

            # --- Encrypt the MessagePack Payload ---
            # The plaintext (P) IS the msgpack_bytes directly.
            # Associated data (epsilon) is empty.
            ciphertext_with_tag = self.toolbox.AEAD_encrypt(
                self.sending_key,
                current_nonce_int,
                msgpack_bytes, # Encrypt the msgpack bytes directly
                b''            # Empty associated data
            )

            if ciphertext_with_tag is None:
                print("Error: AEAD encryption failed for transport message.")
                return None # Don't increment nonce

            # --- Assemble Final WireGuard Transport Message ---
            # Header + Nonce + Encrypted Payload
            transport_message = header_part1 + msg_counter_bytes + ciphertext_with_tag

            # Increment nonce AFTER successful encryption and assembly
            self.sending_nonce_counter += 1

            return transport_message

        except Exception as e:
            print(f"Error during transport message encryption: {e}")
            return None

    def decrypt(self, transport_data: bytes):
        """
        Decrypts a WireGuard transport data message (Type 4).

        Args:
            transport_data (bytes): The received WireGuard message.

        Returns:
            bytes | None: The decrypted plaintext (MessagePack bytes), or None on failure.
        """
        if self.receiving_key is None:
             print("Error: Handshake not complete or keys not derived. Cannot decrypt.")
             return None

        # Minimum length: header(1+3+4) + counter(8) + tag(16) = 32
        if len(transport_data) < 32:
            print("Transport message too short for header+tag")
            return None

        msg_type = transport_data[0:1]
        if msg_type != b'\x04':
            print(f"Not a transport message type (Expected 0x04, Got {msg_type!r})")
            return None

        # Optional: Verify receiver index if needed (matches self.msg_sender_index)

        received_counter_bytes = transport_data[8:16]
        ciphertext_with_tag = transport_data[16:] # Includes payload + Poly1305 tag

        try:
            received_counter_int = struct.unpack('<Q', received_counter_bytes)[0]

            # Decrypt using receiving key
            plaintext_bytes = self.toolbox.AEAD_decrypt(
                self.receiving_key,
                received_counter_int,
                ciphertext_with_tag,
                b'' # Empty associated data
            )

            if plaintext_bytes is None:
                print("Transport message decryption failed! (Likely invalid tag/key/nonce)")
                return None

            # Return the raw decrypted bytes (which should be MessagePack)
            print(f"Decrypted bytes: {plaintext_bytes!r}")
            return plaintext_bytes # Calling code needs to msgpack.unpackb() this

        except struct.error as e:
            print(f"Error unpacking counter: {e}")
            return None
        except Exception as e:
            print(f"Error during transport message decryption: {e}")
            return None