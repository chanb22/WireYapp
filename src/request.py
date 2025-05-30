import random
import transport
import state

"""
Creates messages to send to the chat server.
Implements the CSC4026Z chat protocol specification.
Uses classes of read-only constants for message construction – avoiding hard-coded strings for legibility and reduction of programming errors.
"""


class Message:
    __slots__ = ()  # read-only constants

    # strings
    REQUEST_TYPE: str = "request_type"
    REQUEST_HANDLE: str = "request_handle"
    SESSION: str = "session"
    CHANNEL: str = "channel"
    DESCRIPTION: str = "description"
    OFFSET: str = "offset"
    MESSAGE: str = "message"
    USERNAME: str = "username"
    TO_USERNAME: str = "to_username"

    # session messages
    CONNECT: int = 1
    PING: int = 3
    DISCONNECT: int = 2

    # channel messages
    CHANNEL_CREATE: int = 4
    CHANNEL_LIST: int = 5
    CHANNEL_INFO: int = 6
    CHANNEL_JOIN: int = 7
    CHANNEL_LEAVE: int = 8
    CHANNEL_MESSAGE: int = 9

    # user messages
    SET_USERNAME: int = 13
    USER_LIST: int = 14
    USER_MESSAGE: int = 12
    WHOAMI: int = 11
    WHOIS: int = 10


# generate a random request handle
def get_request_handle() -> int:
    return random.randint(0, 2**32 - 1)


def connect() -> None:
    message = {
        Message.REQUEST_TYPE: Message.CONNECT,
        Message.REQUEST_HANDLE: get_request_handle(),
    }
    transport.send_request(message)


# used for keepalive
def ping(session: int) -> None:
    message = {
        Message.REQUEST_TYPE: Message.PING,
        Message.SESSION: session,
        Message.REQUEST_HANDLE: get_request_handle(),
    }
    transport.send_request(message)


def disconnect(session: int) -> None:
    message = {
        Message.REQUEST_TYPE: Message.DISCONNECT,
        Message.SESSION: session,
        Message.REQUEST_HANDLE: get_request_handle(),
    }
    transport.send_request(message)


def channel_create(session: int, channel: str, description: str) -> None:
    if len(channel) > 20:
        print("Error: channel name cannot be longer than 20 characters.")
        return
    if len(description) > 100:
        print("Error: description cannot be longer than 100 characters.")
        return
    message = {
        Message.REQUEST_TYPE: Message.CHANNEL_CREATE,
        Message.SESSION: session,
        Message.REQUEST_HANDLE: get_request_handle(),
        Message.CHANNEL: channel,
        Message.DESCRIPTION: description,
    }
    transport.send_request(message)


# pageable channel list
def channel_list(session: int, offset: int | None) -> None:
    message = {
        Message.REQUEST_TYPE: Message.CHANNEL_LIST,
        Message.SESSION: session,
        Message.REQUEST_HANDLE: get_request_handle(),
    }
    if offset is not None:
        message[Message.OFFSET] = offset
    state.getting_channel_list = True
    transport.send_request(message)


def channel_info(session: int, channel: str) -> None:
    message = {
        Message.REQUEST_TYPE: Message.CHANNEL_INFO,
        Message.SESSION: session,
        Message.REQUEST_HANDLE: get_request_handle(),
        Message.CHANNEL: channel,
    }
    transport.send_request(message)


def channel_join(session: int, channel: str) -> None:
    message = {
        Message.REQUEST_TYPE: Message.CHANNEL_JOIN,
        Message.SESSION: session,
        Message.REQUEST_HANDLE: get_request_handle(),
        Message.CHANNEL: channel,
    }
    transport.send_request(message)


def channel_leave(session: int, channel: str) -> None:
    message = {
        Message.REQUEST_TYPE: Message.CHANNEL_LEAVE,
        Message.SESSION: session,
        Message.REQUEST_HANDLE: get_request_handle(),
        Message.CHANNEL: channel,
    }
    transport.send_request(message)


def channel_message(session: int, channel: str, msg: str) -> None:
    if len(msg) > 500:
        print("Error: channel message cannot be longer than 500 characters.")
        return
    message = {
        Message.REQUEST_TYPE: Message.CHANNEL_MESSAGE,
        Message.SESSION: session,
        Message.REQUEST_HANDLE: get_request_handle(),
        Message.CHANNEL: channel,
        Message.MESSAGE: msg,
    }
    transport.send_request(message)


def set_username(session: int, username: str) -> None:
    if len(username) > 20:
        print("Error: username cannot be longer than 20 characters.")
        return
    message = {
        Message.REQUEST_TYPE: Message.SET_USERNAME,
        Message.SESSION: session,
        Message.REQUEST_HANDLE: get_request_handle(),
        Message.USERNAME: username,
    }
    transport.send_request(message)


# pageable user list
def user_list(session: int, channel: str | None, offset: int | None) -> None:
    message = {
        Message.REQUEST_TYPE: Message.USER_LIST,
        Message.SESSION: session,
        Message.REQUEST_HANDLE: get_request_handle(),
    }
    if channel is not None:
        message[Message.CHANNEL] = channel  # type: ignore
    if offset is not None:
        message[Message.OFFSET] = offset
    state.getting_user_list = True
    transport.send_request(message)


def user_message(session: int, to_username: str, msg: str) -> None:
    if len(msg) > 500:
        print("Error: user message cannot be longer than 500 characters.")
        return
    message = {
        Message.REQUEST_TYPE: Message.USER_MESSAGE,
        Message.SESSION: session,
        Message.REQUEST_HANDLE: get_request_handle(),
        Message.TO_USERNAME: to_username,
        Message.MESSAGE: msg,
    }
    state.enqueue_message(msg=message)
    transport.send_request(message)


def whoami(session: int) -> None:
    message = {
        Message.REQUEST_TYPE: Message.WHOAMI,
        Message.SESSION: session,
        Message.REQUEST_HANDLE: get_request_handle(),
    }
    transport.send_request(message)


def whois(session: int, username: str) -> None:
    message = {
        Message.REQUEST_TYPE: Message.WHOIS,
        Message.SESSION: session,
        Message.REQUEST_HANDLE: get_request_handle(),
        Message.USERNAME: username,
    }
    transport.send_request(message)
