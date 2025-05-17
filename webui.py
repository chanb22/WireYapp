import streamlit as st


class WebUI:

    def __init__(self):
        pass

    def get_input(self):
        # Chat input at the bottom
        message = st.chat_input("Type here...")
        # self.print_output(message, "User", "😎")
        return message

    def print_output(self, message, username="Bot"):

        # Determine avatar logo
        match username:
            case "Bot":
                avatar = "ai"
            case _:
                avatar = "user"

        # Add message to chat history
        st.session_state.messages.append(
            {
                "avatar": avatar,
                "username": username,
                "content": message,
            }
        )

    def get_state(self):
        return st.session_state.counter

    def set_state(self, value):
        st.session_state.counter = value

    # Display all chat messages in a scrollable container
    def display(self):
        with st.container():
            for msg in st.session_state.messages:
                with st.chat_message(msg["avatar"]):
                    st.markdown(f"**{msg['username']}**: {msg['content']}")

    def rerun(self):
        st.rerun()

    def setup(self):
        # Hide sidebar
        st.set_page_config(page_title="WireYapp", initial_sidebar_state="collapsed")

        # App title
        st.title("💬 WireYapp Chat App")

        # Initialize chat history
        if "messages" not in st.session_state:
            st.session_state.messages = []

        # Initialize state counter
        if "counter" not in st.session_state:
            st.session_state.counter = 0
            # Print welcome message
            self.print_output("Welcome to WireYapp")

        # Allow user to pick username and avatar emoji
        with st.sidebar:
            st.header("User Settings")
            custom_username = st.text_input("Username", value="User")
            custom_avatar = st.text_input("Avatar (emoji)", value="😎")
