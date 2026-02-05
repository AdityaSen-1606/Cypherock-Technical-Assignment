import * as fs from 'fs';
import { CryptoUtils } from './crypto-utils';

export interface ClientKeys {
    serialId: string;
    serialIdHex: string;
    privateKey: Buffer;
    publicKey: Buffer;
    serverPublicKey: Buffer;
}

export class KeyManager {
    private keys: ClientKeys | null = null;

    loadFromFile(path: string): void {
        const content = fs.readFileSync(path, 'utf-8');
        const json = JSON.parse(content);

        this.keys = {
            serialId: json.serial_id,
            serialIdHex: json.serial_id_hex,
            privateKey: Buffer.from(json.private_key, 'hex'),
            publicKey: Buffer.from(json.public_key, 'hex'),
            serverPublicKey: Buffer.from(json.server_public_key, 'hex')
        };

        console.log(`Loaded keys for client: ${this.keys.serialId}`);

        // Verify key derivation
        const derivedPubKey = CryptoUtils.derivePublicKey(this.keys.privateKey);
        const keysMatch = derivedPubKey.equals(this.keys.publicKey);
        console.log(`Key derivation check: ${keysMatch ? 'MATCH' : 'MISMATCH'}`);
        if (!keysMatch) {
            console.log('Stored pubkey:', this.keys.publicKey.toString('hex'));
            console.log('Derived pubkey:', derivedPubKey.toString('hex'));
        }
    }

    getPrivateKey(): Buffer {
        if (!this.keys) throw new Error('Keys not loaded');
        return this.keys.privateKey;
    }

    getPublicKey(): Buffer {
        if (!this.keys) throw new Error('Keys not loaded');
        return this.keys.publicKey;
    }

    getSerialId(): string {
        if (!this.keys) throw new Error('Keys not loaded');
        return this.keys.serialId;
    }

    getSerialIdBuffer(): Buffer {
        if (!this.keys) throw new Error('Keys not loaded');
        return Buffer.from(this.keys.serialId);
    }

    getServerPublicKey(): Buffer {
        if (!this.keys) throw new Error('Keys not loaded');
        return this.keys.serverPublicKey;
    }

    /**
     * Sign data with client's private key
     */
    sign(data: Buffer): Buffer {
        return CryptoUtils.ecdsaSign(this.getPrivateKey(), data);
    }

    /**
     * Verify signature using server's public key
     */
    verifyServerSignature(data: Buffer, signature: Buffer): boolean {
        return CryptoUtils.ecdsaVerify(this.getServerPublicKey(), data, signature);
    }
}
