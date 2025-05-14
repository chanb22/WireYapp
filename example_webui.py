import session
import webui


def get_msg_state_0():
    msg = ""
    msg += "What would you like to do?\n"
    msg += "1. Connect to unencrypted server\n"
    msg += "2. Connect to encrypted server\n"
    msg += "0. Exit"
    return msg


def get_msg_state_1():
    msg = ""
    msg += "What would you like to do?\n"
    msg += "1. Set username\n"
    msg += "2. Send DM to other user\n"
    msg += "3. View all available channels\n"
    msg += "4. View all available users\n"
    msg += "5. View info on specific channel\n"
    msg += "6. View info on specific user\n"
    msg += "7. Create new channel\n"  # Leave channel later
    msg += "8. Join existing channel\n"  # Leave channel later
    msg += "0. Diconnect from server"
    return msg


def main():

    # FIXME: WebUI

    ui = webui.WebUI()

    # Setup UI
    ui.setup()

    # Print initial options
    if ui.get_state() == 0:
        ui.print_output(get_msg_state_0())
        ui.set_state(1)
        ui.rerun()

    # Get user input
    prompt = ui.get_input()

    # Set username
    username = "James"
    sesh = None
    if sesh:
        username = sesh.username

    # Process user input
    if prompt:
        ui.print_output(prompt, username)
        match ui.get_state():
            case 1:
                choice = int(prompt) if prompt.isdigit() else -1
                match choice:
                    case 1:
                        sesh = session.Session()
                        msg = sesh.connect()
                        ui.print_output(msg)
                        ui.print_output(
                            "Your username is:" + sesh.username, sesh.username
                        )
                        ui.print_output(get_msg_state_1())
                        ui.set_state(2)
                    case 2:
                        # below code is temporary, it should be similar to above
                        ui.print_output("Encrypted chat currently unavailable")
                        ui.set_state(0)
                        ui.rerun()
                    case 3:
                        # FIXME: Fix (potentially use final state) or remove this option
                        ui.print_output("Thank you for using WireYapp")
                        exit()
                    case _:
                        ui.print_output("Error: Please enter a valid option")
                        ui.set_state(0)
                        ui.rerun()

            case 2:
                choice = int(prompt) if prompt.isdigit() else -1
                match choice:
                    case 1:
                        pass
                    case 2:
                        pass
                    case 3:
                        pass
                    case 4:
                        pass
                    case 5:
                        pass
                    case 6:
                        pass
                    case 7:
                        pass
                    case 8:
                        pass
                    case 9:
                        ui.print_output("Disconnecting from server...")
                        ui.set_state(0)
                        ui.rerun()
                    case _:
                        ui.print_output("Error: Please enter a valid option")
                        ui.set_state(1)
                        ui.rerun()

    ui.display()


if __name__ == "__main__":
    main()
