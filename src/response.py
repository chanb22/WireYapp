import state

"""
Deconstructs messages from the chat server.
Decides how to handle each message and calls appropriate functions
Message functions carry out work of updating the shared state.
Returns a refresh parameter to the user interface so that NiceGUI knows which parts to refresh.
"""


class Message:
    __slots__ = ()  # read-only constants

    # strings
    REQUEST_TYPE: str = "request_type"
    REQUEST_HANDLE: str = "request_handle"
    SESSION: str = "session"
    CHANNEL: str = "channel"
    CHANNELS: str = "channels"
    DESCRIPTION: str = "description"
    OFFSET: str = "offset"
    MESSAGE: str = "message"
    USERNAME: str = "username"
    TO_USERNAME: str = "to_username"
    NEXT_PAGE: str = "next_page"
    MEMBERS: str = "members"
    OLD_USERNAME: str = "old_username"
    NEW_USERNAME: str = "new_username"
    USERS: str = "users"
    FROM_USERNAME: str = "from_username"
    STATUS: str = "status"
    TRANSPORT: str = "transport"
    WIREGUARD_PUBLIC_KEY: str = "wireguard_public_key"
    ONLINE: str = "online"
    OFFLINE: str = "offline"
    UNKNOWN: str = "unknown"
    UPDATE_REQUESTS: str
    RESPONSE_HANDLE: str = "response_handle"

    # session messages
    CONNECT: int = 22
    PING: int = 24
    DISCONNECT: int = 23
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


# decide what to do when we receive a response by checking the response_type and calling appropriate function
def handle_response(message: dict) -> Message:
    response_type: int | None = message.get("response_type")

    match response_type:
        # session messages
        case Message.CONNECT:
            return connect(message)
        case Message.PING:
            return ping(message)
        case Message.DISCONNECT:
            return disconnect(message)
        case Message.OK:
            return ok(message)
        case Message.ERROR:
            return error(message)
        case Message.SERVER_MESSAGE:
            return server_message(message)
        case Message.SERVER_SHUTDOWN:
            return server_shutdown(message)
        # channel messages
        case Message.CHANNEL_CREATE:
            return channel_create(message)
        case Message.CHANNEL_LIST:
            return channel_list(message)
        case Message.CHANNEL_INFO:
            return channel_info(message)
        case Message.CHANNEL_JOIN:
            return channel_join(message)
        case Message.CHANNEL_LEAVE:
            return channel_leave(message)
        case Message.CHANNEL_MESSAGE:
            return channel_message(message)
        # user messages
        case Message.SET_USERNAME:
            return set_username(message)
        case Message.USER_LIST:
            return user_list(message)
        case Message.USER_MESSAGE:
            return user_message(message)
        case Message.WHOAMI:
            return whoami(message)
        case Message.WHOIS:
            return whois(message)
        case _:
            print("Error: invalid message_type received.")
            return Message.UNKNOWN


def connect(message: dict) -> Message:
    state.session = message.get(Message.SESSION)
    state.username = message.get(Message.USERNAME)
    state.add_server_message(message.get(Message.MESSAGE))
    state.online = True
    return Message.CONNECT


# used for keepalive
def ping(message: dict) -> Message:
    state.keepalive_received = True
    state.online = True
    return Message.ONLINE


def disconnect(message: dict) -> Message:
    state.disconnect_message = message.get(Message.MESSAGE)
    state.disconnect()
    return Message.DISCONNECT


# usually received when a user message was successfully sent
def ok(message: dict) -> Message:
    state.dequeue_message(response_handle=message.get(Message.RESPONSE_HANDLE))
    return Message.OK


# the server didn't like a request
def error(message: dict) -> Message:
    state.error_message = message.get("error")
    return Message.ERROR


def server_message(message: dict) -> Message:
    state.add_server_message(message=message.get(Message.MESSAGE))
    state.notification = "Server: " + message.get(Message.MESSAGE)[:50]
    return Message.SERVER_MESSAGE


def server_shutdown(message: dict) -> Message:
    state.shutdown_message = message.get(Message.MESSAGE)
    state.disconnect()
    return Message.SERVER_SHUTDOWN


def channel_create(message: dict) -> Message:
    state.add_channel(
        name=message.get(Message.CHANNEL), description=message.get(Message.DESCRIPTION)
    )
    state.join_channel(name=message.get(Message.CHANNEL), username=state.username)
    return Message.CHANNEL_CREATE


# get pagable channel list
def channel_list(message: dict) -> Message:
    if state.channel_list_offset == 0:
        state.channel_list_new = message.get(Message.CHANNELS)
    else:
        state.channel_list_new.extend(message.get(Message.CHANNELS))
    if message.get(Message.NEXT_PAGE):
        state.more_channels_available = True
        state.channel_list_offset += 10
    else:
        state.more_channels_available = False
        state.channel_list_offset = 0
    state.update_channel_list(state.channel_list_new)
    state.getting_channel_list = False
    return Message.CHANNEL_LIST


def channel_info(message: dict) -> Message:
    state.update_channel(
        name=message.get(Message.CHANNEL),
        description=message.get(Message.DESCRIPTION),
        members=message.get(Message.MEMBERS),
    )
    print(str(message))
    return Message.CHANNEL_INFO


def channel_join(message: dict) -> Message:
    state.join_channel(
        name=message.get(Message.CHANNEL), username=message.get(Message.USERNAME)
    )
    return Message.CHANNEL_JOIN


def channel_leave(message: dict) -> Message:
    state.leave_channel(
        name=message.get(Message.CHANNEL),
        leaving_username=message.get(Message.USERNAME),
    )
    return Message.CHANNEL_LEAVE


def channel_message(message: dict) -> Message:
    state.add_channel_message(
        name=message.get(Message.CHANNEL),
        message=message.get(Message.MESSAGE),
        message_username=message.get(Message.USERNAME),
    )
    if message.get(Message.USERNAME) != state.username:
        state.notification = (
            message.get(Message.USERNAME)
            + " in "
            + message.get(Message.CHANNEL)
            + ": "
            + message.get(Message.MESSAGE)[:50]
        )
    return Message.CHANNEL_MESSAGE


def set_username(message: dict) -> Message:
    state.update_username(
        old=message.get(Message.OLD_USERNAME), new=message.get(Message.NEW_USERNAME)
    )
    if message.get(Message.OLD_USERNAME) == state.username:
        state.username = message.get(Message.NEW_USERNAME)
    return Message.SET_USERNAME


# get pagable user list
def user_list(message: dict) -> Message:
    if state.user_list_offset == 0:
        state.user_list_new = message.get(Message.USERS)
    else:
        state.user_list_new.extend(message.get(Message.USERS))
    if message.get(Message.NEXT_PAGE):
        state.more_users_available = True
        state.user_list_offset += 20
    else:
        state.more_users_available = False
        state.user_list_offset = 0
    state.update_user_list(state.user_list_new)
    state.getting_user_list = False
    return Message.USER_LIST


def user_message(message: dict) -> Message:
    state.add_user_message(
        message=message.get(Message.MESSAGE),
        username=message.get(Message.FROM_USERNAME),
        message_username=message.get(Message.FROM_USERNAME),
    )
    state.notification = (
        message.get(Message.FROM_USERNAME) + ": " + message.get(Message.MESSAGE)[:50]
    )
    return Message.USER_MESSAGE


# if our username is different, we update our username
def whoami(message: dict) -> Message:
    if state.username != message.get(Message.USERNAME):
        state.update_username(old=state.username, new=message.get(Message.USERNAME))
        state.username = message.get(Message.USERNAME)
        return Message.WHOAMI


def whois(message: dict) -> Message:
    state.update_user(
        name=message.get(Message.USERNAME),
        status=message.get(Message.STATUS),
        channels=message.get(Message.CHANNELS),
        transport=message.get(Message.TRANSPORT),
        wireguard_public_key=message.get(Message.WIREGUARD_PUBLIC_KEY),
    )
    return Message.WHOIS
