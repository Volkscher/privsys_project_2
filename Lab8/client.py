'Clients should only run sufficiently long to send a single message. '
'They should receive from the user a host (default 127.0.0.1), a port (default 9000 proxy server is actually 9001 so we are using that), '
'a name, a message, and a recipient. It can receive these in any order you wish. It will receive from the Mix (or proxy as described below) an ok '
'or error message.'

DEFAULT_PORT = 9001
DEFAULT_HOST = "127.0.0.1"

import socket
import json
import argparse

class Client:
  def initialize(host: str = DEFAULT_HOST, port: int = DEFAULT_PORT, name: str = "", msg: str = "", recipient: str = ""):
    # Define server address and port
    # Create a tcp socket and connect to the server
    client_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    client_socket.connect((host, port))

    # Create the 5 Messages and Send Data
    
    for i in range(5):
      client_socket.sendall((json.dumps({"type": "send", "from": name, "recipient": recipient, "body": (msg + " _count:" + str(i))}) + "\n").encode())
      print(f"Sent message with count: {str(i)}")

    #client_socket.sendall((json.dumps({"type": "send", "from": name, "recipient": recipient, "body": msg}) + "\n").encode())

    print("Message Sent, closing Connection")
    #Close connection
    client_socket.close()



# {"type": "send", "from": "alice", "to": "bob", "body": "meet me at noon"}

def main():
  # Parser usage:
  # python client --name Alice --recipient Bob --msg "Hello World"

  parser = argparse.ArgumentParser(description="Mix batch receiver")
  parser.add_argument("--name",     required=True, help="Your recipient pseudonym")
  parser.add_argument("--host",     default=DEFAULT_HOST)
  parser.add_argument("--port",     type=int, default=DEFAULT_PORT)
  parser.add_argument("--recipient", required = True, help="Who the message is for")
  parser.add_argument("--msg", required = True, help="Message Contents")

  args = parser.parse_args()
  Client.initialize(host = args.host, port = args.port, name = args.name, recipient = args.recipient, msg = args.msg)
    


if __name__ == "__main__":
  main()

'''
import socket
host = '127.0.0.1'
port = 8080
# Create a TCP socket
client_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
# Connect to the server
client_socket.connect((host, port))
# Send data
message = "Hello, Server!"
client_socket.sendall(message.encode())  # Encode string to bytes
# Receive response
response = client_socket.recv(1024).decode()
print("Received from server:", response)
# Close the connection
client_socket.close()
'''


