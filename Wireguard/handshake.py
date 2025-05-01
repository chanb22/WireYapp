import socket
import base64
import nacl.public
import os
from primitives import Primitives
from dotenv import load_dotenv

load_dotenv()

class Handshake:
    # Protocol Constants
    CONSTRUCTION_STR = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"
    IDENTIFIER_STR = "WireGuard v1 zx2c4 Jason@zx2c4.com"
    LABEL_MAC1_STR = "mac1----"
    MESSAGE_TYPE_INITIATION = b'\x01'
    MESSAGE_TYPE_RESPONSE = b'\x02'
    RESERVED_BYTES = b'\x00\x00\x00'
    MAC2_BYTES = b'\x00' * 16
    EMPTY_Q = b'\x00' * 32
    
    def __init__(self, server_address='csc4026z.link', server_port=51820):
        """
        Initializes the Handshake manager, loads keys, defines constants,
        and sets server details. Prepares state variables needed for
        both initiation and response processing.
        """
        # Initialize cryptographic toolbox and network settings
        self.toolbox = Primitives()
        self.server_address = server_address
        self.server_port = server_port
        self.sock = None
        
        # Encode protocol constants to bytes for use in crypto functions
        self.construction_bytes = self.CONSTRUCTION_STR.encode('utf-8')
        self.identifier_bytes = self.IDENTIFIER_STR.encode('utf-8')
        self.label_mac1_bytes = self.LABEL_MAC1_STR.encode('utf-8')
        
        # Load static keys from environment
        self._load_and_prepare_static_keys()
        
        # Initialize handshake state variables
        self._init_handshake_state()
        
        # Initialize transport key placeholders
        self._init_transport_state()
    
    def _init_handshake_state(self):
        """Initialize state variables for the handshake process."""
        self.chain_key = None
        self.hash_state = None
        self.client_ephemeral_private_bytes = None
        self.client_ephemeral_public_bytes = None
        self.msg_sender_index = None
    
    def _init_transport_state(self):
        """Initialize transport state variables."""
        self.sending_key = None
        self.receiving_key = None
        self.sending_nonce = 0
        self.server_sender_index = None

    def _load_and_prepare_static_keys(self):
        """Loads keys from .env, decodes, derives public key, and validates."""
        # Get keys from environment variables
        base64_priv_str = os.getenv("CLIENT_STATIC_PRIVATE_KEY")
        base64_serv_pub_str = os.getenv("SERVER_PUBLIC_KEY")
        
        if not base64_priv_str or not base64_serv_pub_str:
            raise ValueError("CLIENT_STATIC_PRIVATE_KEY or SERVER_PUBLIC_KEY not found in .env")
        
        try:
            # Decode from Base64 to bytes
            self.client_static_private_bytes = base64.b64decode(base64_priv_str)
            self.server_static_public_bytes = base64.b64decode(base64_serv_pub_str)
            
            # Validate key lengths
            if len(self.client_static_private_bytes) != 32:
                raise ValueError("Decoded client private key is not 32 bytes.")
            if len(self.server_static_public_bytes) != 32:
                raise ValueError("Decoded server public key is not 32 bytes.")
            
            # Derive the client's static public key from the private key
            priv_key_obj = nacl.public.PrivateKey(self.client_static_private_bytes)
            self.client_static_public_bytes = priv_key_obj.public_key.encode()
            
            if len(self.client_static_public_bytes) != 32:
                raise ValueError("Derived client public key is not 32 bytes")
            
            print("Static keys loaded and prepared successfully.")
            
        except Exception as e:
            raise ValueError(f"Error processing static keys: {e}") from e

    def _init_handshake_hash_chain(self):
        """Initialize the hash chain for the handshake."""
        # Initialize the hash chain with protocol identifiers
        current_ck = self.toolbox.HASH(self.construction_bytes)
        current_hs = self.toolbox.mix_HASH(current_ck, self.identifier_bytes)
        current_hs = self.toolbox.mix_HASH(current_hs, self.server_static_public_bytes)
        return current_ck, current_hs

    def construct_initiation_message(self):
        """
        Constructs the initiation message and updates instance state
        required for response processing.

        Returns:
            bytes: The complete initiation message ready to be sent, or None on error.
        """
        try:
            # Generate fresh ephemeral keys
            self.client_ephemeral_private_bytes, self.client_ephemeral_public_bytes = self.toolbox.DH_Generate()
            
            # Initialize hash chain
            current_ck, current_hs = self._init_handshake_hash_chain()
            
            # Step 1: Mix ephemeral key into hash chain
            kdf1_res = self.toolbox.kdf1(current_ck, self.client_ephemeral_public_bytes)
            if not kdf1_res:
                return None
            current_ck = kdf1_res[0]
            
            msg_ephemeral = self.client_ephemeral_public_bytes
            current_hs = self.toolbox.mix_HASH(current_hs, msg_ephemeral)
            
            # Step 2: DH exchange and derivation for static key encryption
            dh1_result = self.toolbox.DH(self.client_ephemeral_private_bytes, self.server_static_public_bytes)
            kdf2_result1 = self.toolbox.kdf2(current_ck, dh1_result)
            if not kdf2_result1:
                return None
            current_ck = kdf2_result1[0]
            key1 = kdf2_result1[1]
            
            # Encrypt static key
            msg_static = self.toolbox.AEAD_encrypt(key1, 0, self.client_static_public_bytes, current_hs)
            if msg_static is None:
                return None
            current_hs = self.toolbox.mix_HASH(current_hs, msg_static)
            
            # Step 3: DH between static keys and timestamp encryption
            dh2_result = self.toolbox.DH(self.client_static_private_bytes, self.server_static_public_bytes)
            kdf2_result2 = self.toolbox.kdf2(current_ck, dh2_result)
            if not kdf2_result2:
                return None
            current_ck = kdf2_result2[0]
            key2 = kdf2_result2[1]
            
            # Encrypt timestamp
            current_timestamp_bytes = self.toolbox.Timestamp()
            if current_timestamp_bytes is None:
                return None
            msg_timestamp = self.toolbox.AEAD_encrypt(key2, 0, current_timestamp_bytes, current_hs)
            if msg_timestamp is None:
                return None
            current_hs = self.toolbox.mix_HASH(current_hs, msg_timestamp)
            
            # Assemble message parts
            self.msg_sender_index = os.urandom(4)
            
            initiation_message_bytes_before_mac = (
                self.MESSAGE_TYPE_INITIATION + self.RESERVED_BYTES + self.msg_sender_index +
                msg_ephemeral + msg_static + msg_timestamp
            )
            
            # Compute MACs
            mac1_key_input = self.label_mac1_bytes + self.server_static_public_bytes
            mac1_key = self.toolbox.HASH(mac1_key_input)
            msg_mac1 = self.toolbox.MAC(mac1_key, initiation_message_bytes_before_mac)
            
            # Final assembly
            final_initiation_message = initiation_message_bytes_before_mac + msg_mac1 + self.MAC2_BYTES
            
            # Update instance state
            self.chain_key = current_ck
            self.hash_state = current_hs
            
            print(f"Initiation message constructed ({len(final_initiation_message)} bytes). State updated.")
            return final_initiation_message
            
        except Exception as e:
            print(f"Error during initiation message construction: {e}")
            self._init_handshake_state()  # Reset state on error
            return None

    def send_message(self, message_bytes):
        """Sends the provided message bytes using the class socket."""
        if not message_bytes:
            print("Error: No message provided to send.")
            return False
        
        try:
            # Create or reuse socket
            if self.sock is None:
                self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                print("UDP Socket created for sending.")
                print(f"Connecting socket to {self.server_address}:{self.server_port}...")
                self.sock.connect((self.server_address, self.server_port))
                print("Socket 'connected'.")
            
            print(f"Sending {len(message_bytes)} bytes...")
            bytes_sent = self.sock.send(message_bytes)
            print(f"Sent {bytes_sent} bytes.")
            return True
            
        except socket.gaierror:
            print(f"Error: Could not resolve address {self.server_address}")
            self.close_socket()
            return False
        except ConnectionRefusedError:
            print(f"Error: Connection refused by {self.server_address}:{self.server_port}.")
            self.close_socket()
            return False
        except OSError as e:
            print(f"Socket OS Error during send: {e}")
            self.close_socket()
            return False
        except Exception as e:
            print(f"An unexpected error occurred during sending: {e}")
            self.close_socket()
            return False

    def _parse_response(self, response_data):
        """
        Parse the response data into its component parts.
        
        Args:
            response_data (bytes): The raw response received
            
        Returns:
            dict or None: Parsed components or None if invalid
        """
        if len(response_data) < 76:
            print("Error: Response packet too short.")
            return None
        
        resp_type = response_data[0:1]
        if resp_type != self.MESSAGE_TYPE_RESPONSE:
            print(f"Error: Expected response message type 2, got {resp_type!r}")
            return None
        
        empty_len = len(response_data) - 76
        
        return {
            'type': resp_type,
            'reserved': response_data[1:4],
            'sender_index': response_data[4:8],
            'receiver_index': response_data[8:12],
            'ephemeral': response_data[12:44],
            'empty_encrypted': response_data[44:44 + empty_len],
            'mac1': response_data[44 + empty_len:44 + empty_len + 16],
            'before_mac': response_data[:44 + empty_len]
        }

    def _verify_response_mac(self, resp):
        """Verify the MAC in the response."""
        # Check receiver index matches our sender index
        if resp['receiver_index'] != self.msg_sender_index:
            print(f"Error: Receiver index mismatch. Expected {self.msg_sender_index.hex()}, got {resp['receiver_index'].hex()}")
            return False
        
        # Verify MAC1
        mac1_verify_key = self.toolbox.HASH(self.label_mac1_bytes + self.client_static_public_bytes)
        expected_mac1 = self.toolbox.MAC(mac1_verify_key, resp['before_mac'])
        
        if resp['mac1'] != expected_mac1:
            print("Error: MAC1 verification failed.")
            return False
            
        print("MAC1 Verified.")
        return True

    def _process_response_crypto(self, resp):
        """Process the cryptographic parts of the response."""
        if self.chain_key is None or self.hash_state is None or self.client_ephemeral_private_bytes is None:
            print("Error: Handshake state is missing. Cannot process response.")
            return False
        
        try:
            current_ck = self.chain_key
            current_hs = self.hash_state
            
            # Step 1: Process server ephemeral key
            kdf1_res = self.toolbox.kdf1(current_ck, resp['ephemeral'])
            if not kdf1_res:
                raise ValueError("KDF1 step 1 failed in response")
            current_ck = kdf1_res[0]
            
            current_hs = self.toolbox.mix_HASH(current_hs, resp['ephemeral'])
            
            # Step 2: DH exchange between client ephemeral and server ephemeral
            dh3_result = self.toolbox.DH(self.client_ephemeral_private_bytes, resp['ephemeral'])
            kdf1_res = self.toolbox.kdf1(current_ck, dh3_result)
            if not kdf1_res:
                raise ValueError("KDF1 step 2 failed in response")
            current_ck = kdf1_res[0]
            
            # Step 3: DH exchange between client static and server ephemeral
            dh4_result = self.toolbox.DH(self.client_static_private_bytes, resp['ephemeral'])
            kdf1_res = self.toolbox.kdf1(current_ck, dh4_result)
            if not kdf1_res:
                raise ValueError("KDF1 step 3 failed in response")
            current_ck = kdf1_res[0]
            
            # Step 4: KDF3 with empty Q
            kdf3_result = self.toolbox.kdf3(current_ck, self.EMPTY_Q)
            if not kdf3_result or None in kdf3_result:
                raise ValueError("KDF3 step failed in response")
            current_ck = kdf3_result[0]
            tmp_tau = kdf3_result[1]
            key3 = kdf3_result[2]
            
            current_hs = self.toolbox.mix_HASH(current_hs, tmp_tau)
            
            # Decrypt empty payload
            decrypted_empty = self.toolbox.AEAD_decrypt(key3, 0, resp['empty_encrypted'], current_hs)
            if decrypted_empty is None or decrypted_empty != b'':
                print("Error: Failed to decrypt empty payload or it was not empty.")
                return False
            print("Empty payload decrypted.")
            
            current_hs = self.toolbox.mix_HASH(current_hs, decrypted_empty)
            
            # Derive transport keys
            print("Deriving transport keys...")
            transport_kdf_result = self.toolbox.kdf2(current_ck, b'')
            if not transport_kdf_result or None in transport_kdf_result:
                print("Error: Failed to derive transport keys.")
                return False
            
            self.sending_key = transport_kdf_result[0]
            self.receiving_key = transport_kdf_result[1]
            self.sending_nonce = 0
            
            # Store the server's sender index
            self.server_sender_index = resp['sender_index']
            
            print("Transport keys derived successfully.")
            print(f" Client Sending Key Ready: ...{self.sending_key[-4:].hex()}")
            print(f" Client Receiving Key Ready: ...{self.receiving_key[-4:].hex()}")
            print(f" Server Sender Index (for sending): {self.server_sender_index.hex()}")
            
            # Handshake Complete - clean up sensitive state
            self.chain_key = None
            self.hash_state = None
            self.client_ephemeral_private_bytes = None
            
            return True
            
        except Exception as e:
            print(f"An error occurred during response crypto processing: {e}")
            return False

    def receive_and_process_response(self, buffer_size=2048, timeout=5.0):
        """
        Receives and processes the handshake response message (type 2).
        Validates MACs, performs cryptographic operations, and derives
        transport keys upon successful completion.

        Args:
            buffer_size (int): Maximum bytes to receive.
            timeout (float): Seconds to wait for a response.

        Returns:
            bool: True if handshake response was successful and keys derived, False otherwise.
        """
        if self.sock is None:
            print("Error: No socket available for receiving. Call send_message first or create a socket.")
            return False
        
        try:
            # Set a timeout so receive doesn't block indefinitely
            self.sock.settimeout(timeout)
            
            print(f"Waiting for response (timeout: {timeout} seconds)...")
            response_data = self.sock.recv(buffer_size)
            print(f"Received {len(response_data)} bytes.")
            
        except socket.timeout:
            print(f"Timeout: No response received after {timeout} seconds.")
            return False
        except ConnectionRefusedError:
            print(f"Error: Connection refused by {self.server_address}:{self.server_port}.")
            self.close_socket()
            return False
        except OSError as e:
            print(f"Socket OS Error during receive: {e}")
            self.close_socket()
            return False
        except Exception as e:
            print(f"An unexpected error occurred during receiving: {e}")
            self.close_socket()
            return False
        
        # Parse and validate response
        resp = self._parse_response(response_data)
        if not resp:
            return False
            
        # Verify response MAC
        if not self._verify_response_mac(resp):
            return False
            
        # Process cryptographic parts
        return self._process_response_crypto(resp)

    def close_socket(self):
        """Closes the UDP socket if it is open."""
        if self.sock:
            print("Closing socket...")
            try:
                self.sock.close()
                self.sock = None
                print("Socket closed.")
            except Exception as e:
                print(f"Error closing socket: {e}")

    def initiate_handshake(self):
        """
        Initiates the handshake process with the server.
        
        Returns:
            tuple or None: A tuple containing (socket, sending_key, receiving_key, 
                          server_sender_index, sending_nonce) if successful, 
                          None if handshake fails.
        """
        connected = False
        try:
            # Construct the message and update internal state
            initiation_msg_bytes = self.construct_initiation_message()
            
            if initiation_msg_bytes:
                # Send the constructed message
                if self.send_message(initiation_msg_bytes):
                    print("\nInitiation message sent successfully.")
                    print("Ready to receive response.")
                    if self.receive_and_process_response(): 
                        print("Handshake complete!")
                        connected = True
                    else:
                        print("Handshake failed during response.")
                else:
                    print("\nFailed to send initiation message.")
            else:
                print("\nFailed to construct initiation message.")
                
        except ValueError as e:
            print(f"Initialization or Key Error: {e}")
        except Exception as e:
            print(f"An unexpected error occurred: {e}")
        finally:
            if connected:
                return (self.sock, self.sending_key, self.receiving_key, self.server_sender_index, self.sending_nonce)
            else:
                self.close_socket()
                return None

if __name__ == "__main__": 
    # Example usage
    handshake_manager = Handshake()
    handshake_manager.initiate_handshake()