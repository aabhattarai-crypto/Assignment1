# client_bob.py
import socket, threading, json, base64, os, sys, time
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

HOST = '127.0.0.1'
PORT = 5000

def send_json(conn, obj):
    data = json.dumps(obj).encode()
    conn.sendall(len(data).to_bytes(4,'big') + data)

def recv_json(conn):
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

def save_message_log(filename, entry):
    import json as _json
    if not os.path.exists(filename):
        with open(filename,'w') as f:
            f.write('[]')
    with open(filename,'r+') as f:
        data = _json.load(f)
        data.append(entry)
        f.seek(0)
        f.truncate()
        _json.dump(data, f, indent=2)

def client_main(name):
    priv_path = f'{name}_private.pem'
    pub_path  = f'{name}_public.pem'
    if os.path.exists(priv_path) and os.path.exists(pub_path):
        with open(priv_path,'rb') as f:
            private_key = serialization.load_pem_private_key(f.read(), password=None)
        with open(pub_path,'rb') as f:
            public_key = serialization.load_pem_public_key(f.read())
    else:
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        public_key = private_key.public_key()
        with open(priv_path,'wb') as f:
            f.write(private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.TraditionalOpenSSL,
                encryption_algorithm=serialization.NoEncryption()
            ))
        with open(pub_path,'wb') as f:
            f.write(public_key.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo
            ))
    public_pem = public_key.public_bytes(encoding=serialization.Encoding.PEM,
                                         format=serialization.PublicFormat.SubjectPublicKeyInfo).decode()

    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.connect((HOST, PORT))

    # register
    send_json(s, {'type':'register','name':name,'public_key_pem':public_pem})
    print(f"[{name}] Registered with server.")

    messages_file = f"{name}_messages.json"
    known_sessions = {}

    def recv_loop():
        while True:
            msg = recv_json(s)
            if msg is None:
                break
            sender = msg.get('from')
            payload_b64 = msg.get('payload')
            mtype = msg.get('type')
            print(f"\n[INCOMING] {sender} ({mtype}): {payload_b64[:60]}...")
            if mtype=='session':
                enc = base64.b64decode(payload_b64)
                session_key = private_key.decrypt(
                    enc,
                    padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
                )
                known_sessions[sender] = session_key
                print(f" Decrypted session key: {session_key.hex()}")
                save_message_log(messages_file, {'direction':'in','type':'session','from':sender,'ciphertext':payload_b64,'plaintext':session_key.hex(),'timestamp':time.time()})
            elif mtype=='message':
                b = base64.b64decode(payload_b64)
                nonce = b[:12]
                ct = b[12:]
                session_key = known_sessions.get(sender)
                if session_key:
                    aes = AESGCM(session_key)
                    try:
                        pt = aes.decrypt(nonce, ct, None).decode()
                        print(f" Decrypted message: {pt}")
                        save_message_log(messages_file, {'direction':'in','type':'message','from':sender,'ciphertext':payload_b64,'plaintext':pt,'timestamp':time.time()})
                    except:
                        print(" Decryption failed")
                        save_message_log(messages_file, {'direction':'in','type':'message','from':sender,'ciphertext':payload_b64,'plaintext':None,'timestamp':time.time()})
                else:
                    print(" No session key, cannot decrypt")
                    save_message_log(messages_file, {'direction':'in','type':'message','from':sender,'ciphertext':payload_b64,'plaintext':None,'timestamp':time.time()})

    threading.Thread(target=recv_loop, daemon=True).start()

    print(f"[{name}] Ready. Commands:\n /session <target>\n /msg <target> <message>\n /quit")
    while True:
        cmd = input(f"{name}> ").strip()
        if cmd=='/quit':
            break
        if cmd.startswith('/session '):
            target = cmd.split()[1]
            pubfile = f"{target}_public.pem"
            if not os.path.exists(pubfile):
                print("Target public key not found.")
                continue
            with open(pubfile,'rb') as f:
                target_pub = serialization.load_pem_public_key(f.read())
            session_key = AESGCM.generate_key(bit_length=256)
            enc = target_pub.encrypt(
                session_key,
                padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
            )
            payload_b64 = base64.b64encode(enc).decode()
            send_json(s, {'type':'session','from':name,'to':target,'payload':payload_b64})
            known_sessions[target] = session_key
            save_message_log(messages_file, {'direction':'out','type':'session','to':target,'ciphertext':payload_b64,'plaintext':session_key.hex(),'timestamp':time.time()})
            print(f" Session key sent to {target}")
        elif cmd.startswith('/msg '):
            parts = cmd.split(' ',2)
            if len(parts)<3:
                print("Usage: /msg <target> <message>")
                continue
            target,msgtext = parts[1],parts[2]
            session_key = known_sessions.get(target)
            if not session_key:
                print("No session key for target. Create with /session first.")
                continue
            aes = AESGCM(session_key)
            nonce = os.urandom(12)
            ct = aes.encrypt(nonce,msgtext.encode(),None)
            payload_b64 = base64.b64encode(nonce+ct).decode()
            send_json(s, {'type':'message','from':name,'to':target,'payload':payload_b64})
            save_message_log(messages_file, {'direction':'out','type':'message','to':target,'ciphertext':payload_b64,'plaintext':msgtext,'timestamp':time.time()})
            print(f"Encrypted message sent: {payload_b64[:60]}...")
        else:
            print("Unknown command.")

if __name__ == '__main__':
    if len(sys.argv) < 2:
        print("Usage: python client.py <Name>")
        sys.exit(1)
    client_main(sys.argv[1])
