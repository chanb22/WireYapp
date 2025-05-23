import socket
import datetime
import time
from collections import deque
from encryption_handler import EncryptionHandler
from handshake import Handshake

sock: socket.socket = socket.socket(family=socket.AF_INET, type=socket.SOCK_DGRAM)
server_address: str | None = None
server_port: int | None = None
wireguard_public_key: str | None = "ZixewENi85M3vxEUIu0TC5/nrzuUsHAT4ZTdhc8BC0M="
wireguard_private_key: str | None = None
handshake_manager: Handshake | None = None
encryption_handler: EncryptionHandler | None = None
handshake_busy: bool = True

session: int | None = None
username: str | None = None
keepalive_received: bool = False
online: bool = False

disconnect_message: str | None = None
error_message: str | None = None
shutdown_message: str | None = None

request_times: deque = deque()

message_queue: list = []

notification: str | None = None

getting_user_list: bool = False
getting_channel_list: bool = False

def enqueue_message(msg: dict) -> None:
    message_queue.append(msg)

def dequeue_message(response_handle: int) -> None:
    for message in message_queue:
        if message.get('request_handle') == response_handle:
            add_user_message(message=message.get('message'), username=message.get('to_username'), message_username=username)
            message_queue.remove(message)
            break

def request_made() -> None:
    request_times.append(time.time())

def get_request_count() -> int:
    return len(request_times)

def prune_requests() -> None:
    now: float = time.time()
    while request_times and request_times[0] < now - 60:
        request_times.popleft()

user_example: dict = {
    'username': "clear-pelican12",
    'status': 'active',
    'channels': ["channel1", "channel2"],
    'transport': 'cleartext',
    'wireguard_public_key': None,
    'messages': [
        {
            'message': "This is a very long message!",
            'username': "clear-pelican12",
            'timestamp': datetime.datetime.now().strftime('%c')
        }
    ],
    'unread': 3
}

channel_example: dict = {
    'channel': "channel1",
    'description': "This is a very long channel description.",
    'members': ["clear-pelican12", "another_one"],
    'messages': [
        {
            'message': "Hello there!",
            'username': "clear-pelican12",
            'timestamp': datetime.datetime.now().strftime('%c')
        }
    ],
    'unread': 2
}

server_message_example: dict = {
      'message': "Server message",
      'username': "Server",
      'timestamp': datetime.datetime.now().strftime('%c')
}

users: list[dict] = []
channels: list[dict] = []
server_messages: list[dict] = []
server_message_unread_count: int = 0

current_channel: dict | None = None
current_user: dict | None = None
joined_channels: list[str] = []

channel_list_offset: int = 0
more_channels_available: bool = False
channel_list_new: list = []
got_first_lists = False
user_list_offset: int = 0
more_users_available: bool = False
user_list_new: list = []

def add_user(name: str) -> None:
    user: dict = {
        'username': name,
        'status': None,
        'channels': [],
        'transport': None,
        'wireguard_public_key': None,
        'messages': [],
        'unread': 0
}
    users.append(user)

def remove_user(name: str) -> None:
    for user in users:
        if user.get('username') == name:
            users.remove(user)
            break

def add_channel(name: str, description: str | None) -> None:
    channel: dict = {
        'channel': name,
        'description': description,
        'members': [],
        'messages': [],
        'unread': 0
    }
    channels.append(channel)

def remove_channel(name: str):
    for channel in channels:
        if channel.get('channel') == name:
            channels.remove(channel)
            if channel in joined_channels:
                joined_channels.remove(channel)
            break

def add_channel_message(name: str, message: str, message_username: str) -> None:
    for channel in channels:
        if channel.get('channel') == name:
            add_message(parent=channel, message=message, from_username=message_username)
            break

def add_user_message(message: str, username: str, message_username: str) -> None:
    for user in users:
        if user.get('username') == username:
            add_message(parent=user, message=message, from_username=message_username)
            break
    else:
        add_user(name=username)
        add_user_message(message=message, username=username, message_username=message_username)

def add_server_message(message: str) -> None:
    global server_message_unread_count
    server_messages.append({'message': message, 'username': "Server", 'timestamp': datetime.datetime.now().strftime('%c')})
    server_message_unread_count += 1

def add_message(parent: dict, message: str, from_username: str) -> None:
    parent['messages'].append({'message': message, 'username': from_username, 'timestamp': datetime.datetime.now().strftime('%c')})
    if from_username != username:
        parent['unread'] += 1

def update_channel_list(new: list) -> None:
    new_channel_set = set(new)
    old_channels: list = []
    for channel in channels:
        old_channels.append(channel.get('channel'))
    old_channel_set = set(old_channels)
    for channel in new_channel_set - old_channel_set:
        add_channel(name=channel, description=None)
    for channel in old_channel_set - new_channel_set:
        remove_channel(channel)

def update_user_list(new: list) -> None:
    new_user_set = set(new)
    old_users: list = []
    for user in users:
        old_users.append(user.get('username'))
    old_user_set = set(old_users)
    for user in new_user_set - old_user_set:
        add_user(name=user)
    for user in old_user_set - new_user_set:
        remove_user(name=user)

def update_channel(name: str, description: str, members: list[str]) -> None:
    print('we got to update channel')
    for channel in channels:
        if channel.get('channel') == name:
            print('found the channel')
            channel['description'] = description
            channel['members'] = members
            break

def get_channel_info(channel: dict) -> tuple[str | None, list[str] | None]:
    return channel.get('description'), channel.get('members')

def get_user_info(user: dict) -> tuple[str | None, list[str] | None, str | None, str | None]:
    return user.get('status'), user.get('channels'), user.get('transport'), user.get('wireguard_public_key')

def update_user(name: str, status: str, channels: list[str], transport: str, wireguard_public_key: str | None) -> None:
    for user in users:
        if user.get('username') == name:
            user['status'] = status
            user['channels'] = channels
            user['transport'] = transport
            user['wireguard_public_key'] = wireguard_public_key
            break

def update_username(old: str, new: str) -> None:
    for channel in channels:
        if old in channel['members']:
            for i in range(len(channel['members'])):
                if channel['members'][i] == old:
                    channel['members'][i] = new
                    break
        for i in range(len(channel['messages'])):
            if channel['messages'][i]['username'] == old:
                channel['messages'][i]['username'] = new

    for user in users:
        if user.get('username') == old:
            user['username'] = new
            for i in range(len(user['messages'])):
                if user['messages'][i]['username'] == old:
                    user['messages'][i]['username'] = new
            break

def join_channel(name: str, username: str) -> None:
    global current_channel
    for channel in channels:
        if channel.get('channel') == name:
            channel['members'].append(username)
            if channel not in joined_channels:
                joined_channels.append(channel)
                current_channel = channel
            break
    for user in users:
        if user.get('username') == username:
            user['channels'].append(name)
            break

def leave_channel(name: str, leaving_username: str) -> None:
    global current_channel
    for channel in channels:
        if channel.get('channel') == name:
            channel['members'].remove(leaving_username)
            if channel in joined_channels and leaving_username == username:
                joined_channels.remove(channel)
                current_channel = None
            if len(channel.get('members')) < 1:
                remove_channel(name=name)
            break
    for user in users:
        if user.get('username') == leaving_username:
            user['channels'].remove(name)
            break

def disconnect() -> None:
    global handshake_manager
    global encryption_handler
    global handshake_busy
    global session
    global got_first_lists
    global disconnect_message
    global error_message
    global shutdown_message
    global getting_user_list
    global getting_channel_list
    global users
    global channels
    global server_messages
    global server_message_unread_count
    global current_channel
    global current_user
    global joined_channels
    global wireguard_private_key
    global wireguard_public_key

    wireguard_public_key = None
    wireguard_private_key = None
    handshake_manager = None
    encryption_handler = None
    handshake_busy = True
    session = None
    got_first_lists = False
    error_message = None
    getting_user_list = False
    getting_channel_list = False
    users = []
    channels = []
    server_messages = []
    server_message_unread_count = 0
    current_channel = None
    current_user = None
    joined_channels = []