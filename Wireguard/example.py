from handshake import Handshake
from encryption_handler import EncryptionHandler
import msgpack # Import msgpack
import socket  # Import socket for exceptions
import random  # Import random for request handles

def main():
    # ... (Server details, print statements) ...
    server_address = 'csc4026z.link'
    server_port = 51820

    print(f"=== WireGuard Demo ===")
    print(f"Connecting to: {server_address}:{server_port}")

    handshake_manager = None
    sock = None

    try:
        # Step 1: Handshake
        print("\n[1] Starting handshake...")
        handshake_manager = Handshake(server_address=server_address, server_port=server_port)
        result = handshake_manager.initiate_handshake()

        if not result:
            print("Handshake failed. Exiting.")
            return

        # Step 2: Extract details
        sock, sending_key, receiving_key, server_sender_index, sending_nonce = result
        print("\n[2] Handshake successful!")
        print(f"   Server Index Received: {server_sender_index.hex()}")

        # Step 3: Create encryption handler
        print("\n[3] Setting up encryption...")
        encryption_handler = EncryptionHandler(
            sending_key=sending_key,
            receiving_key=receiving_key,
            server_sender_index=server_sender_index,
            sending_nonce_counter=sending_nonce
        )

        request_handle = random.randint(0, 2**32 - 1)
        connect_command = {
            'request_type': 1,
            'request_handle': request_handle
        }
        print(f"\n[4] Preparing CONNECT command: {connect_command}")

        # Serialize the command using MessagePack
        msgpack_payload = msgpack.packb(connect_command)
        print(f"Serialized Msgpack Payload ({len(msgpack_payload)} bytes): {msgpack_payload.hex()}")

        # Encrypt the MessagePack payload using the handler
        encrypted_message = encryption_handler.encrypt(msgpack_payload) # Pass bytes
       

        if encrypted_message:
            # Send the final encrypted WireGuard transport message
            print(f"Sending encrypted CONNECT message ({len(encrypted_message)} bytes)...")
            bytes_sent = sock.send(encrypted_message)
            print(f"Sent {bytes_sent} bytes successfully!")

            # Step 5: Wait for and process CONNECT response
            print("\n[5] Waiting for CONNECT response...")
            sock.settimeout(10.0)
            try:
                response_data = sock.recv(2048)
                print(f"Received encrypted response ({len(response_data)} bytes)")

                # Decrypt the response (returns MessagePack bytes)
                decrypted_msgpack_bytes = encryption_handler.decrypt(response_data)

                if decrypted_msgpack_bytes:
                    # Attempt to unpack the MessagePack data
                    try:
                        server_response_dict = msgpack.unpackb(decrypted_msgpack_bytes, raw=False)
                        print(f"Server CONNECT response (unpacked): {server_response_dict}")
                    except msgpack.exceptions.UnpackException as e:
                         print(f"Msgpack Error: Failed to unpack CONNECT response: {e}")
                    except Exception as e:
                         print(f"Error processing CONNECT response: {e}")
                else:
                    print("Failed to decrypt CONNECT response.")
            except socket.timeout:
                print("No CONNECT response received from server (timeout).")
            except Exception as e:
                print(f"Error receiving/decrypting CONNECT response: {e}")

        else:
            print("Failed to encrypt CONNECT message.")

    except ValueError as e:
        print(f"Initialization or Key Error: {e}")
    except Exception as e:
        print(f"An unexpected error occurred in main: {e}")
        import traceback
        traceback.print_exc()
    finally:
        print("\n[6] Cleaning up...")
        if handshake_manager:
            handshake_manager.close_socket()
        elif sock:
             sock.close()
        print("Done!")


if __name__ == "__main__":
    main()