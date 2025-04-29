import nacl.bindings
import nacl.public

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
            
    def __main__():
        print("Testing DH")
        Primitives.test_DH()
        print("Testing DH_Generate")
        Primitives.test_DH_Generate()
        
if __name__ == "__main__":
    Primitives.__main__()