from nicegui import ui, app

import state
import threading
import time
import transport
import request
import response

"""
User Interface (NiceGUI)
Entry-point
Web-based, runs local web server.
"""


# Decides which parts of UI to refresh based on received msgs
def refresh(what: response.Message) -> None:
    match what:

        # session messages
        case response.Message.CONNECT:
            if not (
                state.error_message
                or state.disconnect_message
                or state.shutdown_message
            ):
                status.refresh()
            chat.refresh()
        case response.Message.ONLINE:
            if not (
                state.error_message
                or state.disconnect_message
                or state.shutdown_message
            ):
                status.refresh()
        case response.Message.OFFLINE:
            if not (
                state.error_message
                or state.disconnect_message
                or state.shutdown_message
            ):
                status.refresh()
        case response.Message.DISCONNECT:
            status.refresh()
        case response.Message.OK:
            messages.refresh()
        case response.Message.ERROR:
            status.refresh()
        case response.Message.SERVER_MESSAGE:
            homes.refresh()
            messages.refresh()
            if not (
                state.error_message
                or state.disconnect_message
                or state.shutdown_message
            ):
                status.refresh()
        case response.Message.SERVER_SHUTDOWN:
            status.refresh()

        # channel messages
        case response.Message.CHANNEL_CREATE:
            channels.refresh()
            chat.refresh()
        case response.Message.CHANNEL_LIST:
            channels.refresh()
        case response.Message.CHANNEL_INFO:
            channel.refresh()
        case response.Message.CHANNEL_JOIN:
            channel.refresh()
            channels.refresh()
        case response.Message.CHANNEL_LEAVE:
            channels.refresh()
            chat.refresh()
        case response.Message.CHANNEL_MESSAGE:
            channels.refresh()
            messages.refresh()
            if not (
                state.error_message
                or state.disconnect_message
                or state.shutdown_message
            ):
                status.refresh()

        # user messages
        case response.Message.SET_USERNAME:
            if not (
                state.error_message
                or state.disconnect_message
                or state.shutdown_message
            ):
                status.refresh()
            header_buttons.refresh()
            chat.refresh()
        case response.Message.USER_LIST:
            users.refresh()
        case response.Message.USER_MESSAGE:
            users.refresh()
            messages.refresh()
            if not (
                state.error_message
                or state.disconnect_message
                or state.shutdown_message
            ):
                status.refresh()
        case response.Message.WHOAMI:
            if not (
                state.error_message
                or state.disconnect_message
                or state.shutdown_message
            ):
                status.refresh()
        case response.Message.WHOIS:
            user.refresh()
        case response.Message.UPDATE_REQUESTS:
            if not (
                state.error_message
                or state.disconnect_message
                or state.shutdown_message
            ):
                status.refresh()
        # error handling
        case _:
            print("Error: unknown web UI refresh request.")


# Sets dialog message that is reused/shared for errors and information
def dialog_message(heading: str, message: str) -> None:
    with ui.dialog(value=True) as dialog:

        def close_dialog() -> None:
            state.error_message = None
            # disconnect msg
            if state.disconnect_message is not None:
                state.disconnect_message = None
                ui.navigate.to(connect_page)
            # shutdown msg
            if state.shutdown_message is not None:
                state.shutdown_message = None
                ui.navigate.to(connect_page)
            ui.navigate.reload()

        # clear and hide dialog when complete
        dialog.clear()
        dialog.on("hide", close_dialog)
        with ui.card():
            ui.markdown(content="#### " + heading)
            ui.label(text=message)
            ui.button(text="OK", icon="check", on_click=dialog.close)
        dialog.open()


# listener thread - listens for new messages, calls response to handle them
def listener() -> None:
    while True:
        try:
            if not state.handshake_busy:
                message = transport.await_response()
                update = response.handle_response(message=message)
                # call refresh to update UI based on response
                refresh(update)
        except:
            time.sleep(1)


# keepalive thread - periodically (20 secs) sends keepalives
def keepalive() -> None:
    while True:
        try:
            if state.session is not None:
                request.ping(state.session)
                time.sleep(20)
                if not state.keepalive_received:
                    # we must have lost connection
                    state.online = False
                    refresh(response.Refresh.OFFLINE)
                state.keepalive_received = False
        except:
            time.sleep(1)


# thread to maintain/prune the rolling request tracker and update UI to show it (60 sec window)
def request_tracker() -> None:
    while True:
        try:
            state.prune_requests()
            if not (
                state.error_message
                or state.disconnect_message
                or state.shutdown_message
            ):
                status.refresh()
            time.sleep(1)
        except:
            time.sleep(1)


# connect/login page
@ui.page(path="/connect")
def connect_page() -> None:
    ui.colors(primary="#871014")
    # all elements live inside this card
    with ui.card():
        port_changed: bool = False

        def port_changed_func() -> None:
            global port_changed
            port_changed = True

        # encryption toggle
        def encryption_toggled() -> None:
            if encryption_switch.value and not port_changed:
                server_port.value = 51820
            elif not encryption_switch.value and not port_changed:
                server_port.value = 51825

        # welcome msg
        ui.markdown(
            content="""
                    ## **Welcome to WireYapp**
                    #### Let's get connected.
                    """
        )

        # validate input functions
        def validate_address(value) -> None:
            if len(value) < 1:
                return "Server address required"
            else:
                return None

        def validate_port(value) -> None:
            if value > 65535 or value < 0:
                return "Server port invalid"
            else:
                return None

        def validate_wireguard(value) -> None:
            if len(value) != 44:
                return "Must be 44-character base64 encoded WireGuard key"
            else:
                return None

        # get server address and port
        server_address = ui.input(
            label="Server address",
            placeholder="chat.example.org",
            value="csc4026z.link",
            validation=validate_address,
        )
        server_port = ui.number(
            label="Port",
            placeholder=51820,
            value=51820,
            min=0,
            max=65535,
            precision=0,
            on_change=port_changed_func,
            validation=validate_port,
        )
        # get encryption switch
        encryption_switch = ui.switch(
            text="Use WireGuard Encryption", on_change=encryption_toggled, value=True
        )
        # get public key
        wireguard_public_key = ui.input(
            label="WireGuard Public Key (Server)",
            placeholder="ZixewENi85M3vxEUIu0TC5/nrzuUsHAT4ZTdhc8BC0M=",
            value="ZixewENi85M3vxEUIu0TC5/nrzuUsHAT4ZTdhc8BC0M=",
            validation=validate_wireguard,
        ).bind_visibility_from(target_object=encryption_switch, target_name="value")
        # get private key
        wireguard_private_key = ui.input(
            label="WireGuard Private Key (User)", validation=validate_wireguard
        ).bind_visibility_from(target_object=encryption_switch, target_name="value")

        # connect button
        def connect() -> None:
            ui.spinner()
            ui.label(text="Connecting...")
            state.server_address = server_address.value
            state.server_port = server_port.value
            if encryption_switch.value:
                # use encryption
                state.wireguard_public_key = wireguard_public_key.value
                state.wireguard_private_key = wireguard_private_key.value
                transport.handshake()
            else:
                # use cleartext
                state.sock.connect((state.server_address, state.server_port))
                state.handshake_busy = False
            # send the connection request
            request.connect()
            while state.session is None:
                # wait until we are assigned a session
                time.sleep(1)
            # we are connected, let's go to the main index page
            ui.navigate.to(index_page)

        connect_button = ui.button(text="Connect", on_click=connect, icon="login")


# notify UI element for showing notifications of new messages
def notify() -> None:
    ui.notify(
        message=state.notification,
        position="top-right",
        close_button=True,
        type="info",
        color="orange-9",
    )


# decide how to assemble the chat interface
@ui.refreshable
def chat() -> None:
    if (not state.got_first_lists) and (state.session is not None):
        # make our first list request since we never did before
        state.got_first_lists = True
        request.channel_list(session=state.session, offset=None)
        request.user_list(session=state.session, channel=None, offset=None)
    if state.current_user is not None:
        # we have a user selected
        user()
    elif state.current_channel is not None:
        # we have a channel selected
        channel()
    else:
        # we must have server messages selected
        home()


# server messages "home" chat
@ui.refreshable
def home() -> None:
    ui.markdown(content="## Server messages")
    ui.label(text="The server may broadcast messages periodically.")
    ui.separator()
    messages(msgs=state.server_messages)


# channel chat
@ui.refreshable
def channel() -> None:
    # get channels avail
    channel_description, channel_members = state.get_channel_info(state.current_channel)

    # heading information about channel
    with ui.row():

        # show if joined or not
        ui.markdown(content="### " + state.current_channel.get("channel"))

        # refresh button
        def refresh_channel_info() -> None:
            request.channel_info(
                session=state.session, channel=state.current_channel.get("channel")
            )
            ui.spinner()

        with ui.row().classes("w-full justify-start"):
            refresh_button = ui.button(
                text="Refresh Info", icon="refresh", on_click=refresh_channel_info
            )

        # leave channel button
        if state.current_channel in state.joined_channels:

            def leave_channel() -> None:
                request.channel_leave(
                    session=state.session, channel=state.current_channel.get("channel")
                )
                ui.spinner()

            leave_button = ui.button(
                text="Leave Channel", icon="logout", on_click=leave_channel
            )

    # show description
    if channel_description is not None:
        if len(channel_description) > 0:
            ui.label(text=str(channel_description))

    # show channel members
    channel_members_formatted: str = ""
    for member in channel_members:
        if len(channel_members_formatted) > 0:
            channel_members_formatted += ", "
        channel_members_formatted += member
    ui.label(text="Members: " + channel_members_formatted)
    ui.separator()

    # send msgs to channel
    if state.current_channel in state.joined_channels:
        messages(state.current_channel.get("messages"))
    else:
        # must join first before seeing messages
        ui.markdown(content="You aren't joined to this channel.")

        # join channel button
        def join_channel() -> None:
            request.channel_join(
                session=state.session, channel=state.current_channel.get("channel")
            )
            ui.spinner()

        join_button = ui.button(
            text="Join Channel", icon="login", on_click=join_channel
        )


# user chat
@ui.refreshable
def user() -> None:
    # get users avail
    status, channels, transport, wireguard_public_key = state.get_user_info(
        state.current_user
    )

    # heading of user chat
    with ui.row():

        # get user info - online/offline status and transport
        ui.markdown(content="## " + state.current_user.get("username"))
        with ui.card():
            ui.label(text="Status: " + str(status))
        with ui.card():
            ui.label(text="Transport: " + str(transport))

        # refresh user info
        def refresh_user_info() -> None:
            request.whois(
                session=state.session, username=state.current_user.get("username")
            )
            ui.spinner()

        with ui.row().classes("w-full justify-start"):
            refresh_button = ui.button(
                text="Refresh Info", icon="refresh", on_click=refresh_user_info
            )

        # show user public key if avail
        if wireguard_public_key is not None:
            if len(wireguard_public_key) > 0:
                ui.label(text="WireGuard Public Key: " + str(wireguard_public_key))

    # show all channels user joined in
    channels_formatted: str = ""
    for channel in channels:
        if len(channels_formatted) > 0:
            channels_formatted += ", "
        channels_formatted += channel
    ui.label(text="Channels: " + channels_formatted)
    ui.separator()

    # send msgs to user
    messages(state.current_user.get("messages"))


# render messages - stored in a dictionary
@ui.refreshable
def messages(msgs: list[dict]) -> None:
    with ui.column().classes("w-full max-w-2xl mx-auto items-stretch"):
        for msg in msgs:
            sent: bool = False
            # get username for msg
            if msg.get("username") == state.username:
                sent = True
            # show msg in text bubble
            ui.chat_message(
                text=msg.get("message"),
                name=msg.get("username"),
                stamp=msg.get("timestamp"),
                sent=sent,
            ).props("bg-color=red-1")
        # auto scroll to latest message (bottom)
        ui.run_javascript("window.scrollTo(0, document.body.scrollHeight)")


# render status bar at top of screen in header
@ui.refreshable
def status() -> None:

    # check if we need to show error or other messages
    if state.error_message is not None:
        dialog_message(heading="Error", message=state.error_message)
    if state.notification is not None:
        notify()  # we got a notification (new message)
        state.notification = None
    if state.disconnect_message is not None:
        dialog_message(heading="Disconnected", message=state.disconnect_message)
    if state.shutdown_message is not None:
        dialog_message(heading="Server shut down", message=state.shutdown_message)

    # show our current username
    ui.label(text="Username: " + str(state.username))

    # show our online/offline status
    online_status: str = "Offline"
    online_status_icon: str = "cloud_off"
    if state.online:
        online_status = "Online"
        online_status_icon = "cloud"
    ui.label(text=online_status)
    ui.icon(name=online_status_icon)

    # show our encryption status
    encryption_status: str = "Unencrypted"
    encryption_status_icon: str = "no_encryption"
    if (state.wireguard_public_key is not None) and (
        state.wireguard_private_key is not None
    ):
        encryption_status = "Encrypted"
        encryption_status_icon = "lock"
    ui.label(text=encryption_status)
    ui.icon(name=encryption_status_icon)

    # show remaining requests
    ui.label(text="Remaining requests: " + str(100 - state.get_request_count()))


# show list of "homes" which is really just server messages
@ui.refreshable
def homes() -> None:
    with ui.list().props("bordered").style("width: 340px;"):

        # section header
        ui.item_label("Home").props("header").classes("text-bold")
        ui.separator()

        # select home
        def select_home() -> None:
            state.current_channel = None
            state.current_user = None
            state.server_message_unread_count = 0
            channels.refresh()
            users.refresh()
            homes.refresh()
            chat.refresh()

        item = ui.item(on_click=select_home)

        # display home info
        if state.current_channel is None and state.current_user is None:
            item.set_enabled(False)
            state.server_message_unread_count = 0
        with item:
            with ui.item_section().props("avatar"):
                ui.icon("storage")
            with ui.item_section():
                ui.item_label(text="Server messages")
            with ui.item_section().props("side"):
                if state.server_message_unread_count > 0:
                    ui.badge(state.server_message_unread_count)


# show list of channels
@ui.refreshable
def channels() -> None:
    with ui.list().props("bordered").style("width: 340px;"):
        with ui.item_label("Channels").props("header").classes("text-bold"):

            # create channel with name and description
            def create_channel_dialog() -> None:
                def create_channel() -> None:
                    request.channel_create(
                        session=state.session,
                        channel=channel_name.value,
                        description=channel_description.value,
                    )
                    ui.spinner()

                dialog = ui.dialog(value=True)
                with ui.dialog(value=True) as dialog:
                    dialog.clear()
                    with ui.card():
                        ui.markdown(content="#### Create Channel")
                        channel_name = ui.input(label="Name")
                        channel_description = ui.input(label="Description")
                        ui.button(
                            text="Create Channel", icon="add", on_click=create_channel
                        )
                    dialog.open()

            with ui.row().classes("w-full justify-end"):

                # create channel button
                ui.button(
                    text="Create", icon="add", on_click=create_channel_dialog
                ).props("dense")

                def get_channel_list() -> None:
                    request.channel_list(session=state.session, offset=None)
                    channels.refresh()

                # refresh channels button
                ui.button(icon="refresh", on_click=get_channel_list).props("dense")

            if state.getting_channel_list:
                ui.spinner()

        ui.separator()

        # show all channels
        for channel in state.channels:

            # show channel info - unread msgs
            def select_channel(c=channel) -> None:
                state.current_channel = c
                state.current_user = None
                state.current_channel["unread"] = 0
                request.channel_info(
                    session=state.session, channel=state.current_channel.get("channel")
                )
                channels.refresh()
                users.refresh()
                homes.refresh()
                chat.refresh()

            # select channel
            item = ui.item(on_click=select_channel)
            if state.current_channel == channel:
                item.set_enabled(False)
                channel["unread"] = 0
            with item:
                with ui.item_section().props("avatar"):
                    ui.icon("tag")
                with ui.item_section():
                    ui.item_label(channel.get("channel"))
                with ui.item_section().props("side"):
                    if channel.get("unread") > 0:
                        ui.badge(channel.get("unread"))
                    if channel in state.joined_channels:
                        ui.item_label("Joined")

        # load more channels if avail
        if state.more_channels_available:
            with ui.row().classes("w-full justify-center"):
                ui.button(
                    text="Load more...",
                    icon="arrow_drop_down",
                    on_click=lambda: request.channel_list(
                        session=state.session, offset=state.channel_list_offset
                    ),
                ).props("dense")


# show list of users
@ui.refreshable
def users() -> None:
    with ui.list().props("bordered").style("width: 340px;"):
        with ui.item_label("Users").props("header").classes("text-bold"):

            # refresh user list
            def get_user_list() -> None:
                request.user_list(session=state.session, channel=None, offset=None)
                users.refresh()

            with ui.row().classes("w-full justify-end"):
                ui.button(icon="refresh", on_click=get_user_list).props("dense")

            if state.getting_user_list:
                ui.spinner()
        ui.separator()

        # show usernames
        for user in state.users:

            def select_user(u=user) -> None:
                state.current_channel = None
                state.current_user = u
                state.current_user["unread"] = 0
                request.whois(
                    session=state.session, username=state.current_user.get("username")
                )
                users.refresh()
                channels.refresh()
                homes.refresh()
                chat.refresh()

            item = ui.item(on_click=select_user)

            # show user info
            if state.current_user == user:
                item.set_enabled(False)
                user["unread"] = 0
            with item:
                with ui.item_section().props("avatar"):
                    ui.icon("person")
                with ui.item_section():
                    ui.item_label(user.get("username"))
                with ui.item_section().props("side"):
                    if user.get("unread") > 0:
                        ui.badge(user.get("unread"))

        # show more users if avail
        if state.more_users_available:
            with ui.row().classes("w-full justify-center"):
                ui.button(
                    text="Load more...",
                    icon="arrow_drop_down",
                    on_click=lambda: request.user_list(
                        session=state.session,
                        channel=None,
                        offset=state.user_list_offset,
                    ),
                ).props("dense")


# header that contains logo, status, and header buttons
def header() -> None:
    with ui.header().classes("row items-center"):
        ui.image(source="logo.png").classes(add="w-8")
        ui.markdown(content="**WireYapp**")
        status()
        header_buttons()


# header buttons that go in header
@ui.refreshable
def header_buttons() -> None:

    # change username dialog
    def change_username_dialog() -> None:
        def change_username() -> None:
            request.set_username(session=state.session, username=username.value)
            ui.spinner()

        dialog = ui.dialog(value=True)
        with ui.dialog(value=True) as dialog:
            dialog.clear()
            with ui.card():
                ui.markdown(content="#### Change Username")
                username = ui.input(label="New username")
                change_username_button = ui.button(
                    text="Change Username",
                    icon="manage_accounts",
                    on_click=change_username,
                )
            dialog.open()

    with ui.row().classes("w-full justify-start"):
        # change username button
        ui.button(
            text="Change Username",
            icon="manage_accounts",
            on_click=change_username_dialog,
        )
        # disconnect button
        ui.button(
            text="Disconnect",
            icon="logout",
            on_click=lambda: request.disconnect(state.session),
        )


# message input field in fotter
def message_input() -> None:
    def send_message() -> None:
        if (len(text.value) > 0) and (len(text.value) <= 500):
            if state.current_channel is not None:
                request.channel_message(
                    session=state.session,
                    channel=state.current_channel.get("channel"),
                    msg=text.value,
                )
            elif state.current_user is not None:
                request.user_message(
                    session=state.session,
                    to_username=state.current_user.get("username"),
                    msg=text.value,
                )
        text.value = ""

    text = (
        ui.input(
            label="Type here",
            validation=lambda value: (
                "Message exceeds 500 character limit" if len(value) > 500 else None
            ),
        )
        .props('rounded outlined input-class=mx-3 input-style="color: white"')
        .classes("flex-grow")
        .on("keydown.enter", send_message)
    )
    with text:
        ui.button(icon="send", on_click=send_message).props("rounded")


# left drawer filled with channel and user lists
def drawer() -> None:
    with ui.left_drawer(bottom_corner=True).props("behavior=desktop width=375"):
        homes()
        channels()
        users()


# footer containing message input
def footer() -> None:
    with ui.footer():
        message_input()


# main index page which the chat interface is rendered to
@ui.page(path="/")
def index_page() -> None:
    ui.colors(primary="#871014")
    if state.session is None:
        # we aren't connected yet - let's go connect first
        ui.navigate.to(connect_page)
    header()
    drawer()
    footer()
    chat()


# start background threads on app launch
def start_threads() -> None:
    listener_thread = threading.Thread(target=listener, daemon=True)
    keepalive_thread = threading.Thread(target=keepalive, daemon=True)
    request_tracker_thread = threading.Thread(target=request_tracker, daemon=True)

    listener_thread.start()
    keepalive_thread.start()
    request_tracker_thread.start()


# main function invoked on start
def main() -> None:
    app.on_startup(handler=start_threads)
    ui.run(title="WireYapp", favicon="logo.png", dark=None, port=8080)


# __mp_main__ is needed here for NiceGUI
if __name__ in {"__main__", "__mp_main__"}:
    main()
