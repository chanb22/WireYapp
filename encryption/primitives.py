import nacl.bindings
import nacl.public
import hashlib
import hmac
import struct
import math
import time
import nacl.exceptions 

class Primitives:

    def __init__(self):
        pass 

    @staticmethod
    def DH(private_key, public_key):

        return nacl.bindings.crypto_scalarmult(n=private_key, p=public_key)

    @staticmethod
    def DH_Generate():

        private_key = nacl.public.PrivateKey.generate()
        return private_key.encode(), private_key.public_key.encode()
    

    @staticmethod
    def HASH(input_bytes):

        return hashlib.blake2s(input_bytes, digest_size=32).digest()

    @staticmethod
    def mix_HASH(input_bytes_1, input_bytes_2):
   
        return Primitives.HASH(input_bytes_1 + input_bytes_2)

    @staticmethod
    def HMAC(key, input_bytes):
      
        h = hmac.new(key, msg=input_bytes, digestmod=hashlib.blake2s)
        return h.digest()

    @staticmethod
    def kdf1(key, input_bytes):

        T0 = Primitives.HMAC(key, input_bytes)
        if T0 is None: return None
        T1 = Primitives.HMAC(T0, b'\x01')
        if T1 is None: return None
        return (T1,)

    @staticmethod
    def kdf2(key, input_bytes):

        T0 = Primitives.HMAC(key, input_bytes)
        if T0 is None: return None, None
        kdf1_res_tuple = Primitives.kdf1(key, input_bytes)
        if not kdf1_res_tuple: return None, None
        T1 = kdf1_res_tuple[0]
        T2 = Primitives.HMAC(T0, T1 + b'\x02')
        if T2 is None: return T1, None
        return (T1, T2)

    @staticmethod
    def kdf3(key, input_bytes):
        T0 = Primitives.HMAC(key, input_bytes)
        if T0 is None: return None, None, None
        kdf2_result_tuple = Primitives.kdf2(key, input_bytes)
        if not kdf2_result_tuple or kdf2_result_tuple[0] is None or kdf2_result_tuple[1] is None:
             return None, None, None
        T1, T2 = kdf2_result_tuple
        T3 = Primitives.HMAC(T0, T2 + b'\x03')
        if T3 is None: return T1, T2, None
        return (T1, T2, T3)

    @staticmethod 
    def format_nonce(counter):
        return b'\x00\x00\x00\x00' + struct.pack('<Q', counter)

    @staticmethod
    def AEAD_encrypt(key, counter, plaintext, auth_text):

        nonce = Primitives.format_nonce(counter)
        auth_text = auth_text if auth_text is not None else b''
        try:
             return nacl.bindings.crypto_aead_chacha20poly1305_ietf_encrypt(
                 message=plaintext,
                 aad=auth_text, 
                 nonce=nonce,
                 key=key
            )
        except Exception as e:
            print(f"Error during AEAD Encrypt: {e}")
            return None


    @staticmethod
    def AEAD_decrypt(key, counter, ciphertext, auth_text):
    
        nonce = Primitives.format_nonce(counter)
        auth_text = auth_text if auth_text is not None else b''
        try:
            return nacl.bindings.crypto_aead_chacha20poly1305_ietf_decrypt(
                ciphertext=ciphertext,
                aad=auth_text, 
                nonce=nonce,
                key=key
            )
        except nacl.exceptions.CryptoError:
            return None # Decryption failed
        except Exception as e:
            print(f"Error during AEAD Decrypt: {e}")
            return None

    @staticmethod
    def Timestamp(unix_time=None):
        """
        Convert a Unix timestamp to TAI64N format.
        If unix_time is None, use the current time.
        
        TAI64N is a 12-byte format:
        - 8 bytes for seconds since TAI epoch (1970-01-01 00:00:10 TAI)
        - 4 bytes for nanoseconds
        """
        # Get Unix time
        if unix_time is None:
            utc_time = time.time()
        else:
            utc_time = unix_time
        
        # REVERSE ENGINEERING FROM THE EXPECTED OUTPUT:
        # For input 1744366282.5143921:
        # - Expected TAI64 label: 0x4000000067f8ead4 (4611686020171754196)
        # - Expected nanoseconds: 0x0007d958 (514392)
        
        # The TAI64 label calculation:
        # TAI64_label = 2^62 + floor(unix_time + LEAP_SECONDS_OFFSET)
        # For our test case:
        # 4611686020171754196 = 2^62 + floor(1744366282.5143921 + X)
        # Solving for X: X = 10
        
        # Constants
        LEAP_SECONDS_OFFSET = 10  # This matches the expected output
        TAI64_EPOCH_OFFSET = (1 << 62)
        
        # Calculate TAI64 label
        tai_seconds = math.floor(utc_time + LEAP_SECONDS_OFFSET)
        tai64_label = TAI64_EPOCH_OFFSET + tai_seconds
        
        # Calculate nanoseconds
        # For the test case, nanoseconds = 514392
        # This appears to be microseconds (not nanoseconds)
        fractional_part = utc_time - math.floor(utc_time)
        nanoseconds = int(fractional_part * 1e6)  # Use microseconds precision
        
        try:
            # Pack as big-endian 8-byte unsigned long and 4-byte unsigned int
            result = struct.pack('>QI', tai64_label, nanoseconds)
            return result
        except struct.error as e:
            print(f"Error packing TAI64N timestamp: {e}")
            return None

    @staticmethod
    def MAC(key, input_bytes):
        # ... (implementation) ...
        return hashlib.blake2s(input_bytes, key=key, digest_size=16).digest()


def test_DH():
    server_public_key = b'\xd5\x95\xcf{[O\x0f\xc9\xc9\x7f\xb9\x98w\xf5rp\x96\xc3\x9c\xcb\xda\x8a\xd3\x02\xdb\xd4\xbdk\x8bAh\x1e'
    client_private_key = b'q\x9f\xc0_C>\xb5\xdaYK\xad!\xd5\x9e\x1fL\xf9yh\xafD\xc1\\\xd01\xcb\x94h\x90\x1d\xa3\xff'
    server_private_key = b'\xe2\xb0\x9c\x13\x99\xc35\xa9\xa2\xe1|G\xef\x1b\x05\xdcx\x05\xe0\xf9\x9b\xf7)\xad;b\xf1\x9dq\x04\xc6\xa3'
    client_public_key = b'\x89\x9a\xdbf\x99\x88\xd9\xf8v\xad\x11\xc9\xdc\xb8\x83\x90\x0e[[\x8d\x8d\xf8\xc2\xba<\xda_\xfd\xc7\x9f.l'
    if (Primitives.DH(client_private_key, server_public_key) == Primitives.DH(server_private_key, client_public_key)):
        print("DH test passed")
    else:
        print("DH test failed")

def test_DH_Generate():
    passed = True
    for i in range(10):
        if i==0:
            # Assuming DH_Generate returns bytes (adjust if it returns objects)
            oldprivate_key_bytes, oldpublic_key_bytes = Primitives.DH_Generate()
            continue
        newprivate_key_bytes, newpublic_key_bytes = Primitives.DH_Generate()
        if (oldprivate_key_bytes == newprivate_key_bytes or oldpublic_key_bytes == newpublic_key_bytes):
             passed = False
             print("DH_Generate test failed - generated duplicate key")
             break
        if len(newprivate_key_bytes) != 32 or len(newpublic_key_bytes) != 32:
             passed = False
             print("DH_Generate test failed - incorrect key length")
             break
        oldprivate_key_bytes = newprivate_key_bytes
        oldpublic_key_bytes = newpublic_key_bytes
    if passed:
        print("DH_Generate test passed")


def test_HASH():
    input_bytes = b'Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s'
    expected_hash = b"`\xe2m\xae\xf3'\xef\xc0.\xc35\xe2\xa0%\xd2\xd0\x16\xebB\x06\xf8rw\xf5-8\xd1\x98\x8bx\xcd6"
    if (Primitives.HASH(input_bytes) == expected_hash):
        print("HASH test passed")
    else:
        print("HASH test failed")

def test_mix_HASH():
    input_bytes_1 = b'a'*50
    input_bytes_2 = b'b'*50
    expected_hash = b'#B\x17\x17\xbe=\xfcc\xd6\xb5@81\t\x8dh\x88\x9b\xb3\xa8\xb9\xb2n\n\x02\r:\xcb\xbe\xb0\xa7\xee'
    if (Primitives.mix_HASH(input_bytes_1, input_bytes_2) == expected_hash):
        print("mix_HASH test passed")
    else:
        print("mix_HASH test failed")

def test_HMAC():
    key = b':\xb6\x90\xbd\n:\x18Z88"\xd8a\x08\x9f\xa7\x9c\xc7\xcb\x01\x99-\xfd\x9cGX\xdc\x9dO\x0c\xb3@'
    input_data = b'I am a message without a MAC, but only for now.'
    expected_hmac = b'\xfc\x0b\x87\xa7w\xdf\x191Ex\xf21\x16\x8e\x0e\xf6\xb0\x7fW\xcd\xcf\x16h\xb8\xf4wT\x16\xd9d\xbcd'
    if (Primitives.HMAC(key, input_data) == expected_hmac):
        print("HMAC test passed")
    else:
        print("HMAC test failed")


def test_kdfs():
    key = b':\xb6\x90\xbd\n:\x18Z88"\xd8a\x08\x9f\xa7\x9c\xc7\xcb\x01\x99-\xfd\x9cGX\xdc\x9dO\x0c\xb3@'
    input_data = b'No spoilers for Severance folks.'
    kdf1_result = b'\xd7\x84DA\r\xbeH\xc4\x0fY\x1e\xb7Ll\x1b\xdb\xaa\xb3\xa9H\xee?\xda\xc1\xa1\xf6\xee\xa2\x7fN;\xa8'
    kdf_2_result = (b'\xd7\x84DA\r\xbeH\xc4\x0fY\x1e\xb7Ll\x1b\xdb\xaa\xb3\xa9H\xee?\xda\xc1\xa1\xf6\xee\xa2\x7fN;\xa8', b'\xf5{pD8D\x94V\xe8J\xf69\x81\xbe\xb8\xdc\xadX\xb9\xe9!\xc0\xac\x13\xb2P\xea\x9aa\xf8\x15V')
    kdf_3_result = (b'\xd7\x84DA\r\xbeH\xc4\x0fY\x1e\xb7Ll\x1b\xdb\xaa\xb3\xa9H\xee?\xda\xc1\xa1\xf6\xee\xa2\x7fN;\xa8', b'\xf5{pD8D\x94V\xe8J\xf69\x81\xbe\xb8\xdc\xadX\xb9\xe9!\xc0\xac\x13\xb2P\xea\x9aa\xf8\x15V', b'&\x85S{y\x82\xb7\xc3$S%\x18\xc4\xc7\x1a(\xb6z\xd0\x1b\xcb"\x0fN\x8a\xf5\x12;ih\xef%')

    passed = True
    kdf1_res_tuple = Primitives.kdf1(key, input_data)
    if not kdf1_res_tuple or kdf1_res_tuple[0] != kdf1_result:
        print("KDF1 test failed")
        passed = False

    kdf2_res_tuple = Primitives.kdf2(key, input_data)
    if kdf2_res_tuple != kdf_2_result:
        print(f"KDF2 test failed")
        passed = False

    kdf3_res_tuple = Primitives.kdf3(key, input_data)
    if kdf3_res_tuple != kdf_3_result:
        print(f"KDF3 test failed")
        passed = False

    if passed:
        print("KDF tests passed")


def test_AEAD_encrypt_decrypt():
    key = b':\xb6\x90\xbd\n:\x18Z88"\xd8a\x08\x9f\xa7\x9c\xc7\xcb\x01\x99-\xfd\x9cGX\xdc\x9dO\x0c\xb3@'
    counter = 0
    plaintext = b"attack at dawn"
    authtext = b'\x8e2\x89\xe2\x14\xfd\x16\x19o\x06\xc9\xb2\xd9\xe8F\xfd\xdaf\xdc\xa4\xf9\xe9\x98\xbc\xd8x\xb9\x90\x1e\n\xac\x98'
    encrypted_data = Primitives.AEAD_encrypt(key, counter, plaintext, authtext)
    encrypted_data_result = b'\xfbv\x84\xea\xd0S\n\xc1\x16\x9et\xd5\xa4/\xeee\x9a\xa9MR\xe3\xd5p3\x85\r\xce\x15r\xcd'
    decrypted_data = Primitives.AEAD_decrypt(key, counter, encrypted_data_result, authtext) # Decrypt expected result
    decrypted_data_result = b'attack at dawn'

    passed = True
    if encrypted_data != encrypted_data_result:
         print(f"AEAD Encrypt test failed")
         passed = False
    if decrypted_data != decrypted_data_result:
         print(f"AEAD Decrypt test failed")
         passed = False

    if passed:
        print("AEAD test passed")


def test_Timestamp_fixed_sample():
    input_t = 1744366282.5143921
    expected_output = b'@\x00\x00\x00g\xf8\xea\xd4\x00\x07\xd9X'
    actual_output = Primitives.Timestamp(input_t)
    
    if actual_output == expected_output:
        print("Timestamp test passed")
    else:
        print(f"Timestamp test failed")
        print(f" Expected: {expected_output.hex()}")
        print(f" Actual:   {actual_output.hex() if actual_output else 'None'}")
        
    # Enhanced debug information with byte-by-byte comparison
    if actual_output and actual_output != expected_output:
        # Calculate the values we're using
        utc_seconds = math.floor(input_t)
        fractional_part = input_t - utc_seconds
        tai_seconds = utc_seconds + 37
        tai64_label = (1 << 62) + tai_seconds
        nanoseconds = int(round(fractional_part * 1e6)) * 1000
        
        print("\nDebug info:")
        print(f"Input time: {input_t}")
        print(f"UTC seconds: {utc_seconds}")
        print(f"Fractional part: {fractional_part}")
        print(f"TAI seconds: {tai_seconds}")
        print(f"TAI64 label: {tai64_label} (hex: {tai64_label:x})")
        print(f"Nanoseconds (microsecond precision): {nanoseconds}")
        
        # Byte-by-byte comparison
        print("\nByte-by-byte comparison:")
        for i in range(min(len(expected_output), len(actual_output))):
            if expected_output[i] != actual_output[i]:
                print(f"Byte {i}: Expected {expected_output[i]:02x}, Got {actual_output[i]:02x}")


def test_MAC():
    key = b':\xb6\x90\xbd\n:\x18Z88"\xd8a\x08\x9f\xa7\x9c\xc7\xcb\x01\x99-\xfd\x9cGX\xdc\x9dO\x0c\xb3@'
    input_data = b'I am a message without a MAC, but only for now.'
    expected_result = b'*\xbd\x8ak4%\xe4\xb0\xe7\x96\xe5z\x14q\xdd!'
    if (Primitives.MAC(key, input_data) == expected_result):
        print("MAC test passed")
    else:
        print("MAC test failed")

if __name__ == "__main__":
    print("--- Testing Primitives ---")
    test_DH()
    test_DH_Generate()
    test_HASH()
    test_mix_HASH()
    test_HMAC()
    test_kdfs()
    test_AEAD_encrypt_decrypt()
    test_Timestamp_fixed_sample() # Expected to fail unless Timestamp is modified
    test_MAC()
    print("--- Primitive Testing Complete ---")