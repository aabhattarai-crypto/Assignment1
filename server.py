import socket
import threading
import json
import base64

HOST = '127.0.0.1'
PORT = 5000

clients = {}
lock = threading.Lock()

def recv_json(conn):
    try:
        length_bytes = conn.recv(4)
        if not length_bytes:
            return None
        length = int.from_bytes(length_bytes, 'big')
        data = b''
        while len(data) < length:
            more = conn.recv(length - len(data))
            if not more:
                return None
            data += more
        return json.loads(data.decode())
    except:
        return None

def send_json(conn, obj):
    data = json.dumps(obj).encode()
    conn.sendall(len(data).to_bytes(4,'big') + data)

def handle_client(conn, addr):
    try:
        reg = recv_json(conn)
        if reg is None or reg.get('type') != 'register':
            conn.close()
            return
        name = reg['name']
        pubkey_pem = reg['public_key_pem']

        with lock:
            clients[name] = {'conn': conn, 'addr': addr, 'pub': pubkey_pem}
        print(f"[SERVER] Registered {name} from {addr}")

        while True:
            msg = recv_json(conn)
            if msg is None:
                break
            sender = msg.get('from')
            recipient = msg.get('to')
            payload = msg.get('payload','')
            print(f"[SERVER] {sender} -> {recipient}: {payload[:80]}")

            with lock:
                dest = clients.get(recipient)
            if dest:
                try:
                    send_json(dest['conn'], msg)
                    print(f"[SERVER] Forwarded to {recipient}")
                except Exception as e:
                    print(f"[SERVER] Error forwarding to {recipient}: {e}")
            else:
                print(f"[SERVER] Recipient {recipient} not connected.")
    except Exception as e:
        print("[SERVER] Exception:", e)
    finally:
        with lock:
            for k,v in list(clients.items()):
                if v['conn'] is conn:
                    del clients[k]
                    print(f"[SERVER] {k} disconnected.")
        conn.close()

def start_server():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind((HOST, PORT))
    s.listen()
    print(f"[SERVER] Listening on {HOST}:{PORT}")
    while True:
        conn, addr = s.accept()
        threading.Thread(target=handle_client, args=(conn, addr), daemon=True).start()

if __name__ == '__main__':
    start_server()