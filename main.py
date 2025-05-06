import asyncio
import socket
import random
import msgpack
from dataclasses import dataclass
import nacl
import nacl.bindings
import nacl.public

# Base64 encoded server static public key = ZixewENi85M3vxEUIu0TC5/nrzuUsHAT4ZTdhc8BC0M=
SERVER_STATIC_PUBLIC_KEY = b'f,^\xc0Cb\xf3\x937\xbf\x11\x14"\xed\x13\x0b\x9f\xe7\xaf;\x94\xb0p\x13\xe1\x94\xdd\x85\xcf\x01\x0bC'

class State:
    sock: socket.socket = None
    session: int = None
    username: str = None
    keepalive: bool = False
    listener_task: asyncio.Task = None
    keepalive_task: asyncio.Task = None
    pending_requests: list[dict] = []

def DH(private_key, public_key):
    return nacl.bindings.crypto_scalarmult(n=private_key, p=public_key)

def DH_Generate():
    private_key = nacl.public.PrivateKey.generate()
    return (private_key, secret_key.public_key)

def AEAD():
    pass

def Hash():
    pass

def MixHash():
    pass

def Mac():
    pass

def Hmac():
    pass

def Kdf():
    pass

def Timestamp():
    pass

def encryptRequest(request: dict) -> bytes:
    pass

def decryptResponse(response: bytes) -> dict:
    pass

def get_request_handle() -> int:
    return random.randint(0, 2**32 - 1)

class RequestType:
    __slots__ = () # read-only constants
    
    # session messages
    CONNECT:int = 1
    DISCONNECT:int = 23
    PING:int = 3

    # channel messages
    CHANNEL_CREATE:int = 4
    CHANNEL_LIST:int = 5
    CHANNEL_INFO:int = 6
    CHANNEL_JOIN:int = 7
    CHANNEL_LEAVE:int = 8
    CHANNEL_MESSAGE:int = 9

    # user messages
    SET_USERNAME:int = 13
    USER_LIST:int = 14
    USER_MESSAGE:int = 12
    WHOAMI:int = 11
    WHOIS:int = 10

class ResponseType:
    __slots__ = () # read-only constants

    # session messages
    CONNECT: int = 22
    DISCONNECT: int = 22
    PING: int = 24
    OK: int = 21
    ERROR: int = 20
    SERVER_MESSAGE: int = 36
    SERVER_SHUTDOWN: int = 37

    # channel messages
    CHANNEL_CREATE: int = 25
    CHANNEL_LIST: int = 26
    CHANNEL_INFO: int = 27
    CHANNEL_JOIN: int = 28
    CHANNEL_LEAVE: int = 29
    CHANNEL_MESSAGE: int = 30

    # user messages
    SET_USERNAME: int = 34
    USER_LIST: int = 35
    USER_MESSAGE: int = 33
    WHOAMI: int = 32
    WHOIS: int = 31

@dataclass (frozen=True)
class Request:
    request_type: int
    request_handle: int = get_request_handle()

@dataclass (frozen=True)
class ConnectRequest(Request):
    request_type = RequestType.CONNECT

@dataclass (frozen=True)
class PingRequest(Request):
    request_type: int = RequestType.PING
    session: int = State.session

async def response_handler(response: dict) -> None:
    response_type: int = response.get('response_type')
    print("DEBUG: RESPONSE TYPE IS:", response_type, "ResponseType.CONNECT is", ResponseType.CONNECT)
    response_handle: int = response.get('response_handle')
    if response_handle is not None:
        removed: bool = False
        for pending_request in State.pending_requests:
            if pending_request.get('request_handle') == response_handle:
                State.pending_requests.remove(pending_request)
                removed = True
        if removed:
            print("DEBUG: removed pending request")
        else:
            print("DEBUG: failed to remove pending request")
    else:
        print("DEBUG: response_handle is None")

    match response_type:
        # session messages
        case ResponseType.CONNECT:
            if State.session is None: # we are connected
                State.session = response.get('session')
                print("DEBUG: connected.", "session:", State.session)
            else: # we are disconnected
                State.session = None
                print("DEBUG: disconnected.")
        case ResponseType.PING:
            State.keepalive = True
            print("DEBUG: received keepalive response")
        case ResponseType.OK:
            print("DEBUG: received ok response")
        case ResponseType.ERROR:
            print("DEBUG: received error response:", response.get('error'))
        case ResponseType.SERVER_MESSAGE:
            print("DEBUG: received server message:", response.get('message'))
        case ResponseType.SERVER_SHUTDOWN:
            print("DEBUG: server shutdown:", response.get('message'))
        # channel messages
        case ResponseType.CHANNEL_CREATE:
            print("DEBUG: received channel create response. channel:", response.get('name'), ". description:", response.get('description'))
        case ResponseType.CHANNEL_LIST:
            print("DEBUG: received channel list response")
        case ResponseType.CHANNEL_INFO:
            print("DEBUG: received channel info response")
        case ResponseType.CHANNEL_JOIN:
            print("DEBUG: received channel join response")
        case ResponseType.CHANNEL_LEAVE:
            print("DEBUG: received channel leave response")
        case ResponseType.CHANNEL_MESSAGE:
            print("DEBUG: received channel message response")
        # user messages
        case ResponseType.SET_USERNAME:
            print("DEBUG: received set username response")
        case ResponseType.USER_LIST:
            print("DEBUG: recieved user list response")
        case ResponseType.USER_MESSAGE:
            print("DEBUG: received user message response")
        case ResponseType.WHOAMI:
            print("DEBUG: received whoami response")
        case ResponseType.WHOIS:
            print("DEBUG: received whois response")
        case _:
            print("DEBUG: received invalid response_type")


async def response_listener() -> None:
    loop = asyncio.get_running_loop()
    while True:
        try:
            response, address = await loop.sock_recvfrom(State.sock, 4096)
            response = msgpack.unpackb(response)
            print("DEBUG: calling response_handler() with received response:", response)
            await response_handler(response)
        except Exception:
            print("DEBUG: exception in listener")
            await asyncio.sleep(1)

async def keepalive() -> None:
    while State.session is not None:
        try:
            request: dict = {'request_type': RequestType.PING,
                             'session': State.session,
                             'request_handle': get_request_handle()}
            await send_request(request=request)
            await asyncio.sleep(20)
            if not State.keepalive:
                print("DEBUG: keepalive is false for too long")
            State.keepalive = False
        except Exception:
            print("DEBUG: exception in keepalive")
            await asyncio.sleep(1)

async def send_request(request: dict) -> None:
    print("DEBUG: appending", request)
    State.pending_requests.append(request)
    request = msgpack.packb(request)
    loop = asyncio.get_running_loop()
    print("DEBUG: sending request")
    await loop.sock_sendall(State.sock, request)
    print("DEBUG: sent request.")

async def user_input() -> None:
#    loop = asyncio.get_running_loop()
#    while True:
#        message = await asyncio.to_thread(input, "Message")

    await asyncio.sleep(3)

    request: dict = {'request_type': RequestType.CONNECT,
                     'request_handle': get_request_handle()}
    await send_request(request=request)

    await asyncio.sleep(3)

    request: dict = {'request_type': RequestType.CHANNEL_LIST,
                     'session': State.session,
                     'request_handle': get_request_handle()}
    await send_request(request=request)

    await asyncio.sleep(3)

    request: dict = {'request_type': RequestType.USER_LIST,
                     'session': State.session,
                     'request_handle': get_request_handle()}
    await send_request(request=request)

    await asyncio.sleep(3)

    request: dict = {'request_type': RequestType.WHOAMI,
                     'session': State.session,
                     'request_handle': get_request_handle()}
    await send_request(request=request)

    await asyncio.sleep(3)

    request: dict = {'request_type': RequestType.DISCONNECT,
                     'session': State.session,
                     'request_handle': get_request_handle()}
    await send_request(request=request)

    await asyncio.sleep(10)

async def main():
    print("Welcome to WireYap!")
    server_address: str = 'csc4026z.link'
    server_port: int = 51825
    State.sock = socket.socket(family=socket.AF_INET, type=socket.SOCK_DGRAM)
    State.sock.setblocking(False)
    State.sock.connect((server_address, server_port))

    await asyncio.gather(response_listener(), keepalive(), user_input())

if __name__ == "__main__":
    asyncio.run(main=main())