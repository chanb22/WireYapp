import nacl.bindings
import nacl.public
import hashlib
import hmac
import struct
import math
import time

class Primitives:
    
    
    """Creating and Testing Primitives for Encryption
    """
    
    def DH(private_key, public_key):
        return nacl.bindings.crypto_scalarmult(n=private_key, p=public_key)
    
    def test_DH():
        server_public_key = b'\xd5\x95\xcf{[O\x0f\xc9\xc9\x7f\xb9\x98w\xf5rp\x96\xc3\x9c\xcb\xda\x8a\xd3\x02\xdb\xd4\xbdk\x8bAh\x1e'
        client_private_key = b'q\x9f\xc0_C>\xb5\xdaYK\xad!\xd5\x9e\x1fL\xf9yh\xafD\xc1\\\xd01\xcb\x94h\x90\x1d\xa3\xff'
        
        server_private_key = b'\xe2\xb0\x9c\x13\x99\xc35\xa9\xa2\xe1|G\xef\x1b\x05\xdcx\x05\xe0\xf9\x9b\xf7)\xad;b\xf1\x9dq\x04\xc6\xa3'
        client_public_key = b'\x89\x9a\xdbf\x99\x88\xd9\xf8v\xad\x11\xc9\xdc\xb8\x83\x90\x0e[[\x8d\x8d\xf8\xc2\xba<\xda_\xfd\xc7\x9f.l'
        
        if (Primitives.DH(client_private_key, server_public_key) == Primitives.DH(server_private_key, client_public_key)):
            print("DH test passed")
        else:
            print("DH test failed")

    def DH_Generate():
        private_key = nacl.public.PrivateKey.generate()
        return (private_key, private_key.public_key)
    
    def test_DH_Generate():
        passed = True
        for i in range(10):
            if(i==0):
                oldprivate_key, oldpublic_key = Primitives.DH_Generate()
                continue
            newprivate_key, newpublic_key = Primitives.DH_Generate()
            if (oldprivate_key == newprivate_key and oldpublic_key == newpublic_key):
                passed = False
                print("DH_Generate test failed")
                break
            oldprivate_key = newprivate_key
            oldpublic_key = newpublic_key
        if(passed):
            print("DH_Generate test passed")
    
    def HASH(input_bytes):
        return hashlib.blake2s(input_bytes, digest_size=32).digest()
    
    def test_HASH():
        input_bytes = b'Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s'
        expected_hash = b"`\xe2m\xae\xf3'\xef\xc0.\xc35\xe2\xa0%\xd2\xd0\x16\xebB\x06\xf8rw\xf5-8\xd1\x98\x8bx\xcd6"
        if (Primitives.HASH(input_bytes) == expected_hash):
            print("HASH test passed")
        else:
            print("HASH test failed")
    
    def mix_HASH(input_bytes_1,input_bytes_2):
        return Primitives.HASH(input_bytes_1 + input_bytes_2)
    
    def test_mix_HASH():
        input_bytes_1 = b'a'*50
        input_bytes_2 = b'b'*50
        expected_hash = b'#B\x17\x17\xbe=\xfcc\xd6\xb5@81\t\x8dh\x88\x9b\xb3\xa8\xb9\xb2n\n\x02\r:\xcb\xbe\xb0\xa7\xee'
        if (Primitives.mix_HASH(input_bytes_1, input_bytes_2) == expected_hash):
            print("mix_HASH test passed")
        else:
            print("mix_HASH test failed")
    
    def HMAC(key, input_bytes):
        h = hmac.new(key, msg=input_bytes, digestmod=hashlib.blake2s)
        return h.digest()
    
    def test_HMAC():
        key = b':\xb6\x90\xbd\n:\x18Z88"\xd8a\x08\x9f\xa7\x9c\xc7\xcb\x01\x99-\xfd\x9cGX\xdc\x9dO\x0c\xb3@'
        input = b'I am a message without a MAC, but only for now.'
        expected_hmac = b'\xfc\x0b\x87\xa7w\xdf\x191Ex\xf21\x16\x8e\x0e\xf6\xb0\x7fW\xcd\xcf\x16h\xb8\xf4wT\x16\xd9d\xbcd'
        if (Primitives.HMAC(key, input) == expected_hmac):
            print("HMAC test passed")
        else:
            print("HMAC test failed")
    
    def kdf1(key,input_bytes):
        T0 = Primitives.HMAC(key, input_bytes)
        return Primitives.HMAC(T0, b'\x01')
    
    def kdf2(key,input_bytes):
        T0 = Primitives.HMAC(key, input_bytes)
        T1 = Primitives.kdf1(key,input_bytes)
        T2 = Primitives.HMAC(T0, T1 + b'\x02')
        return (T1,T2)
    
    def kdf3(key,input_bytes):
        T0 = Primitives.HMAC(key, input_bytes)
        T1 = Primitives.kdf1(key,input_bytes)
        T2 = Primitives.kdf2(key,input_bytes)[1]
        T3 = Primitives.HMAC(T0,T2 + b'\x03')
        return (T1,T2,T3)
    
    def test_kdfs():
        key = b':\xb6\x90\xbd\n:\x18Z88"\xd8a\x08\x9f\xa7\x9c\xc7\xcb\x01\x99-\xfd\x9cGX\xdc\x9dO\x0c\xb3@'
        input = b'No spoilers for Severance folks.'
        
        kdf1_result = b'\xd7\x84DA\r\xbeH\xc4\x0fY\x1e\xb7Ll\x1b\xdb\xaa\xb3\xa9H\xee?\xda\xc1\xa1\xf6\xee\xa2\x7fN;\xa8'
        kdf_2_result = (b'\xd7\x84DA\r\xbeH\xc4\x0fY\x1e\xb7Ll\x1b\xdb\xaa\xb3\xa9H\xee?\xda\xc1\xa1\xf6\xee\xa2\x7fN;\xa8', b'\xf5{pD8D\x94V\xe8J\xf69\x81\xbe\xb8\xdc\xadX\xb9\xe9!\xc0\xac\x13\xb2P\xea\x9aa\xf8\x15V')
        kdf_3_result = (b'\xd7\x84DA\r\xbeH\xc4\x0fY\x1e\xb7Ll\x1b\xdb\xaa\xb3\xa9H\xee?\xda\xc1\xa1\xf6\xee\xa2\x7fN;\xa8', b'\xf5{pD8D\x94V\xe8J\xf69\x81\xbe\xb8\xdc\xadX\xb9\xe9!\xc0\xac\x13\xb2P\xea\x9aa\xf8\x15V', b'&\x85S{y\x82\xb7\xc3$S%\x18\xc4\xc7\x1a(\xb6z\xd0\x1b\xcb"\x0fN\x8a\xf5\x12;ih\xef%')
        
        if (Primitives.kdf1(key, input) != kdf1_result):
            print("KDF1 test failed")
            return
        elif(Primitives.kdf2(key, input) != kdf_2_result):
            print("KDF2 test failed")
        elif(Primitives.kdf3(key, input) != kdf_3_result):
            print("KDF3 test failed")
        else:
            print("KDF tests passed")
    

    def format_nonce(counter):
        # 64-bit counter, little-endian, preceded by 32 bits of zero padding.
        return b'\x00\x00\x00\x00' + struct.pack('<Q', counter) # <Q is little-endian 64-bit unsigned int

    def AEAD_encrypt(key, counter, plaintext, auth_text):
        nonce = Primitives.format_nonce(counter)
        # Ensure auth_text is bytes, even if empty (use b'')
        auth_text = auth_text if auth_text is not None else b''
        return nacl.bindings.crypto_aead_chacha20poly1305_ietf_encrypt(
            message=plaintext,
            aad=auth_text,
            nonce=nonce,
            key=key
        )

    def AEAD_decrypt(key, counter, ciphertext, auth_text):
        nonce = Primitives.format_nonce(counter)
        # Ensure auth_text is bytes, even if empty (use b'')
        auth_text = auth_text if auth_text is not None else b''
        try:
            return nacl.bindings.crypto_aead_chacha20poly1305_ietf_decrypt(
                ciphertext=ciphertext,
                aad=auth_text,
                nonce=nonce,
                key=key
            )
        except nacl.exceptions.CryptoError:
            # Decryption failed (invalid tag/ciphertext)
            return None # Or raise an exception
    
    def test_AEAD_encrypt_decrypt():
        key = b':\xb6\x90\xbd\n:\x18Z88"\xd8a\x08\x9f\xa7\x9c\xc7\xcb\x01\x99-\xfd\x9cGX\xdc\x9dO\x0c\xb3@'
        counter = 0
        plaintext = b"attack at dawn"
        authtext = b'\x8e2\x89\xe2\x14\xfd\x16\x19o\x06\xc9\xb2\xd9\xe8F\xfd\xdaf\xdc\xa4\xf9\xe9\x98\xbc\xd8x\xb9\x90\x1e\n\xac\x98'
        encrypted_data = Primitives.AEAD_encrypt(key, counter, plaintext, authtext)
        encrypted_data_result = b'\xfbv\x84\xea\xd0S\n\xc1\x16\x9et\xd5\xa4/\xeee\x9a\xa9MR\xe3\xd5p3\x85\r\xce\x15r\xcd'
        decrypted_data = Primitives.AEAD_decrypt(key, counter, encrypted_data, authtext)
        decrypted_data_result = b'attack at dawn'
        
        if (encrypted_data == encrypted_data_result and decrypted_data == decrypted_data_result):
            print("AEAD test passed")
        else:   
            print("AEAD test failed")
    

    def Timestamp(unix_time=None):
        # Constants
        CURRENT_LEAP_SECONDS_OFFSET = 37  # TAI is ahead of UTC by this many seconds (as of 2023)
        TAI64_EPOCH_OFFSET = (1 << 62)    # 2^62 offset for TAI64 format
        
        # Get UTC time
        if unix_time is not None:
            utc_time = unix_time
        else:
            utc_time = time.time()
        
        # Convert UTC time to TAI time for seconds calculation
        tai_time = utc_time + CURRENT_LEAP_SECONDS_OFFSET
        
        # Calculate the TAI64 label (seconds since epoch with offset)
        tai_seconds = math.floor(tai_time)
        tai64_label = TAI64_EPOCH_OFFSET + tai_seconds
        
        # Calculate nanoseconds from the UTC time's fractional part
        nanoseconds = int((utc_time % 1) * 1e9)
        nanoseconds = max(0, min(nanoseconds, 999999999))  # Clamp to valid range
        
        try:
            # Pack as big-endian: 8 bytes for seconds, 4 bytes for nanoseconds
            result = struct.pack('>QL', tai64_label, nanoseconds)
            return result
        except struct.error as e:
            print(f"Error packing TAI64N timestamp: {e}")
            return None


    def test_Timestamp_fixed_sample():
        # ACKNOWLEDGEMENT RE: TEST SAMPLE:
        # The specific test sample provided in the practical instructions
        # (t = 1744366282.5143921 -> b'@\x00\x00\x00g\xf8\xea\xd4\x00\x07\xd9X')
        # appears to have been generated using a historical TAI-UTC offset of +10 seconds,
        # whereas the current offset is +37 seconds (as defined in CURRENT_LEAP_SECONDS_OFFSET).
        # Furthermore, the nanosecond component in the sample (514392) seems truncated or
        # inconsistent with the fractional part of the input time (0.5143921), for which
        # the correct nanosecond calculation is 514392137.
        
        input_t = 1744366282.5143921
        # Expected output from your sample (libtai docs example seems different)
        expected_output = b'@\x00\x00\x00g\xf8\xea\xd4\x00\x07\xd9X' # 12 bytes
        
        if Primitives.Timestamp(input_t) == expected_output:
            print("Timestamp test passed")  
        else:
            print("Timestamp test failed")
    
    def MAC(key, input_bytes):
        return hashlib.blake2s(input_bytes, key=key, digest_size=16).digest()
    
    def test_MAC():
        key = b':\xb6\x90\xbd\n:\x18Z88"\xd8a\x08\x9f\xa7\x9c\xc7\xcb\x01\x99-\xfd\x9cGX\xdc\x9dO\x0c\xb3@'
        input = b'I am a message without a MAC, but only for now.'
        expected_result = b'*\xbd\x8ak4%\xe4\xb0\xe7\x96\xe5z\x14q\xdd!'
        
        if (Primitives.MAC(key, input) == expected_result):
            print("MAC test passed")
        else:
            print("MAC test failed")

        

                
    def __main__():
        print("Testing DH")
        Primitives.test_DH()
        print("Testing DH_Generate")
        Primitives.test_DH_Generate()
        print("Testing HASH")
        Primitives.test_HASH()
        print("Testing mix_HASH")
        Primitives.test_mix_HASH()
        print("Testing HMAC")
        Primitives.test_HMAC()
        print("Testing KDFs")
        Primitives.test_kdfs()
        print("Testing AEAD")
        Primitives.test_AEAD_encrypt_decrypt()
        print("Testing Timestamp")
        Primitives.test_Timestamp_fixed_sample()
        print("Testing MAC")
        Primitives.test_MAC()
        
if __name__ == "__main__":
    Primitives.__main__()