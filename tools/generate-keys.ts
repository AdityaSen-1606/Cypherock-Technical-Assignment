import * as crypto from 'crypto';
import * as fs from 'fs';
import * as path from 'path';

// secp256k1 curve parameters
const CURVE_ORDER = BigInt('0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141');

interface ClientKeys {
    serial_id: string;
    serial_id_hex: string;
    private_key: string;
    public_key: string;
    server_public_key: string;
}

interface ServerKeys {
    server: {
        private_key: string;
        public_key: string;
    };
    registered_clients: Array<{
        serial_id: string;
        serial_id_hex: string;
        public_key: string;
    }>;
}

// Simple secp256k1 key generation using Node.js crypto
function generateKeyPair(): { privateKey: string; publicKey: string } {
    // Generate a random 32-byte private key
    let privateKeyBytes: Buffer;
    do {
        privateKeyBytes = crypto.randomBytes(32);
        // Ensure it's within valid range [1, n-1]
    } while (BigInt('0x' + privateKeyBytes.toString('hex')) >= CURVE_ORDER ||
             BigInt('0x' + privateKeyBytes.toString('hex')) === 0n);

    // Use Node's ECDH to derive the public key
    const ecdh = crypto.createECDH('secp256k1');
    ecdh.setPrivateKey(privateKeyBytes);
    const publicKeyBytes = ecdh.getPublicKey();

    return {
        privateKey: privateKeyBytes.toString('hex'),
        publicKey: publicKeyBytes.toString('hex')
    };
}

function generateKeys(serialId: string): void {
    console.log(`Generating keys for serial ID: ${serialId}`);

    // Generate server keys
    const serverKeys = generateKeyPair();
    console.log('Server keys generated');

    // Generate client keys
    const clientKeys = generateKeyPair();
    console.log('Client keys generated');

    const serialIdHex = Buffer.from(serialId).toString('hex');

    // Create client key file
    const clientData: ClientKeys = {
        serial_id: serialId,
        serial_id_hex: serialIdHex,
        private_key: clientKeys.privateKey,
        public_key: clientKeys.publicKey,
        server_public_key: serverKeys.publicKey
    };

    // Create server key file
    const serverData: ServerKeys = {
        server: {
            private_key: serverKeys.privateKey,
            public_key: serverKeys.publicKey
        },
        registered_clients: [{
            serial_id: serialId,
            serial_id_hex: serialIdHex,
            public_key: clientKeys.publicKey
        }]
    };

    // Ensure keys directory exists
    const keysDir = path.join(__dirname, '..', 'keys');
    if (!fs.existsSync(keysDir)) {
        fs.mkdirSync(keysDir, { recursive: true });
    }

    // Write key files
    const clientKeysPath = path.join(keysDir, 'client_keys.json');
    const serverKeysPath = path.join(keysDir, 'server_keys.json');

    fs.writeFileSync(clientKeysPath, JSON.stringify(clientData, null, 2));
    fs.writeFileSync(serverKeysPath, JSON.stringify(serverData, null, 2));

    console.log('\nKeys generated successfully!');
    console.log(`Client keys saved to: ${clientKeysPath}`);
    console.log(`Server keys saved to: ${serverKeysPath}`);
    console.log(`\nClient Serial ID: ${serialId}`);
    console.log(`Client Public Key: ${clientKeys.publicKey.substring(0, 40)}...`);
    console.log(`Server Public Key: ${serverKeys.publicKey.substring(0, 40)}...`);
}

// Run
const serialId = process.argv[2] || `CYPH-${Date.now()}`;
generateKeys(serialId);
