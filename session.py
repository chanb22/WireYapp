import msgpack
import socket
import random


class Session:

    # -- Init function
    def __init__(self):
        self.session = None
        self.username = None
        self.sock = None

    # -- Helper functions
    def send_request(self, request):
        self.sock.send(msgpack.packb(request))
        data, addr = self.sock.recvfrom(4096)
        response = msgpack.unpackb(data)
        return response

    # -- Session message functions
    def connect(self):
        # Connect to socket because this function is entry point
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.connect(("csc4026z.link", 51825))

        # Format request
        request = {
            "request_type": 1,
            "request_handle": random.randint(0, 2**32 - 1),
        }

        # Send request and receive response
        response = self.send_request(request)

        # Process response
        self.session = response["session"]
        self.username = response["username"]
        print(response["message"])

    def ping(self):
        # Format request
        request = {
            "request_type": 3,
            "request_handle": random.randint(0, 2**32 - 1),
        }

        # Send request and ignore response
        _ = self.send_request(request)

        # NOTE: We can have error handling here by checking if the response if correct
        #       If resonse not correct than re-ping until correct
        #       However, not critical because we send a PING message every 20 seconds
        #       We can apply this same metholodgy to other functions tho cause UDP unreliable

    def disconnect(self):
        # Format request
        request = {
            "request_type": 23,
            "session": self.session,
            "request_handle": random.randint(0, 2**32 - 1),
        }

        # Send request and receive response
        response = self.send_request(request)

        # Process response
        print(response["message"])

        # NOTE: This function is broken on the server end

    def channel_create(self, channel, description=""):
        # Format request
        request = {
            "request_type": 4,
            "session": self.session,
            "request_handle": random.randint(0, 2**32 - 1),
            "channel": channel,
            "description": description,
        }

        # Send request and receive response
        response = self.send_request(request)

        # Process response
        print("Sucessfully created channel: " + response["channel"])

    def channel_list(self):
        next_page = True
        offset=0
        channels = []
        while(next_page):
            # Format request
            request = {
                "request_type": 5,
                "session": self.session,
                "request_handle": random.randint(0, 2**32 - 1),
                "offset": offset,
            }

            # Send request and receive response
            response = self.send_request(request)

            # Process response
            next_page = response["next_page"]
            channels += response["channels"]

            # Update offset
            offset+=1

        print("Available channels:")
        for channel in channels:
            print(channel)

