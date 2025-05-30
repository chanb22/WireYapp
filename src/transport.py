import msgpack
import state
from handshake import Handshake
from encryption_handler import EncryptionHandler

"""
Handles the packing and unpacking of messages using msgpack.
Uses the UDP socket to send and receive data.
Uses encryption classes to handle encryption, if enabled.
"""


# send a request out the socket
def send_request(request: dict) -> None:
    data = msgpack.packb(request)
    if (
        state.handshake_manager is not None
        and state.encryption_handler is not None
        and state.wireguard_private_key is not None
        and state.wireguard_public_key is not None
    ):
        # use encryption if we are set up to do so
        data = state.encryption_handler.encrypt(msgpack_bytes=data)
    state.sock.send(data)
    state.request_made()


# wait for a response from the socket
def await_response() -> dict:
    data = state.sock.recvfrom(4096)[0]
    if (
        state.handshake_manager is not None
        and state.encryption_handler is not None
        and state.wireguard_private_key is not None
        and state.wireguard_public_key is not None
    ):
        # decrypt if we are set up to do so
        data = state.encryption_handler.decrypt(transport_data=data)
    response: dict = msgpack.unpackb(data)
    return response


# perform the initial WireGuard encryption handshake
def handshake() -> None:
    state.handshake_busy = True
    state.handshake_manager = Handshake(
        server_address=state.server_address, server_port=state.server_port
    )
    result = state.handshake_manager.initiate_handshake()

    if not result:
        print("Error: encryption handshake failed.")
        state.error_message = "Encryption handshake failed."
        return
    state.sock, sending_key, receiving_key, server_sender_index, sending_nonce = result

    state.encryption_handler = EncryptionHandler(
        sending_key=sending_key,
        receiving_key=receiving_key,
        server_sender_index=server_sender_index,
        sending_nonce_counter=sending_nonce,
    )
    state.handshake_busy = False


# connect the socket so it knows where to send data to
def connect_sock() -> None:
    state.sock.connect((state.server_address, state.server_port))
    state.handshake_busy = False
