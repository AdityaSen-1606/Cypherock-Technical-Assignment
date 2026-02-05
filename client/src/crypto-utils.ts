/**
 * Cryptographic utilities for the Cypherock client.
 *
 * Library Usage:
 * - Node.js 'crypto' module: Used for SHA256, random generation, public key derivation
 * - 'elliptic' library: Used for ECDSA sign/verify and ECC point arithmetic
 *   (provides compatibility with trezor-crypto on the server)
 */
import * as crypto from 'crypto';
import { ec as EC } from 'elliptic';

const secp256k1 = new EC('secp256k1');

// Curve order for secp256k1
const CURVE_ORDER = BigInt('0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141');

export interface ECCPoint {
    x: Buffer;
    y: Buffer;
}

export class CryptoUtils {
    /**
     * SHA256 hashing using Node.js crypto module
     */
    static sha256(data: Buffer): Buffer {
        return crypto.createHash('sha256').update(data).digest();
    }

    /**
     * ECDSA sign using elliptic library (compatible with trezor-crypto)
     */
    static ecdsaSign(privateKey: Buffer, digest: Buffer): Buffer {
        // Create key pair from private key
        const keyPair = secp256k1.keyFromPrivate(privateKey);

        // Sign the digest
        const signature = keyPair.sign(digest, { canonical: true });

        // Return signature in r||s format (64 bytes)
        const r = Buffer.from(signature.r.toArray('be', 32));
        const s = Buffer.from(signature.s.toArray('be', 32));

        return Buffer.concat([r, s]);
    }

    /**
     * ECDSA verify using elliptic library (compatible with trezor-crypto)
     */
    static ecdsaVerify(publicKey: Buffer, digest: Buffer, signature: Buffer): boolean {
        try {
            // Parse signature from r||s format
            const r = signature.slice(0, 32);
            const s = signature.slice(32, 64);

            // Create key from public key (skip 0x04 prefix for uncompressed)
            const key = secp256k1.keyFromPublic({
                x: publicKey.slice(1, 33).toString('hex'),
                y: publicKey.slice(33, 65).toString('hex')
            });

            // Verify signature
            return key.verify(digest, { r: r.toString('hex'), s: s.toString('hex') });
        } catch (err) {
            console.error('ECDSA verify error:', err);
            return false;
        }
    }

    /**
     * Derive public key from private key using Node.js crypto ECDH
     */
    static derivePublicKey(privateKey: Buffer): Buffer {
        const ecdh = crypto.createECDH('secp256k1');
        ecdh.setPrivateKey(privateKey);
        return ecdh.getPublicKey();  // Returns uncompressed format (65 bytes)
    }

    /**
     * Scalar multiplication: scalar * point
     */
    static scalarMultiply(scalar: bigint, point: ECCPoint): ECCPoint {
        const p = secp256k1.curve.point(
            point.x.toString('hex'),
            point.y.toString('hex')
        );
        const result = p.mul(scalar.toString(16));

        return {
            x: Buffer.from(result.getX().toArray('be', 32)),
            y: Buffer.from(result.getY().toArray('be', 32))
        };
    }

    /**
     * Generator multiplication: scalar * G
     */
    static generatorMultiply(scalar: bigint): ECCPoint {
        // Handle scalar = 0 (returns point at infinity)
        if (scalar === 0n) {
            return this.getInfinity();
        }

        // Ensure scalar is within valid range
        const normalizedScalar = ((scalar % CURVE_ORDER) + CURVE_ORDER) % CURVE_ORDER;

        const result = secp256k1.g.mul(normalizedScalar.toString(16));

        return {
            x: Buffer.from(result.getX().toArray('be', 32)),
            y: Buffer.from(result.getY().toArray('be', 32))
        };
    }

    /**
     * Point addition
     */
    static pointAdd(p1: ECCPoint, p2: ECCPoint): ECCPoint {
        // Handle infinity
        if (this.isInfinity(p1)) return p2;
        if (this.isInfinity(p2)) return p1;

        const point1 = secp256k1.curve.point(
            p1.x.toString('hex'),
            p1.y.toString('hex')
        );
        const point2 = secp256k1.curve.point(
            p2.x.toString('hex'),
            p2.y.toString('hex')
        );
        const result = point1.add(point2);

        return {
            x: Buffer.from(result.getX().toArray('be', 32)),
            y: Buffer.from(result.getY().toArray('be', 32))
        };
    }

    /**
     * Point subtraction: p1 - p2 = p1 + (-p2)
     */
    static pointSubtract(p1: ECCPoint, p2: ECCPoint): ECCPoint {
        const negP2 = this.pointNegate(p2);
        return this.pointAdd(p1, negP2);
    }

    /**
     * Point negation: -P (negate y coordinate)
     */
    static pointNegate(p: ECCPoint): ECCPoint {
        if (this.isInfinity(p)) return p;

        const point = secp256k1.curve.point(
            p.x.toString('hex'),
            p.y.toString('hex')
        );
        const negated = point.neg();

        return {
            x: Buffer.from(negated.getX().toArray('be', 32)),
            y: Buffer.from(negated.getY().toArray('be', 32))
        };
    }

    /**
     * Get generator G (secp256k1 base point)
     */
    static getGeneratorG(): ECCPoint {
        return {
            x: Buffer.from(secp256k1.g.getX().toArray('be', 32)),
            y: Buffer.from(secp256k1.g.getY().toArray('be', 32))
        };
    }

    /**
     * Get generator H (nothing-up-my-sleeve point)
     * H = SHA256("Cypherock_H_Generator") * G
     */
    static getGeneratorH(): ECCPoint {
        const seed = this.sha256(Buffer.from('Cypherock_H_Generator'));
        const scalar = BigInt('0x' + seed.toString('hex')) % CURVE_ORDER;
        return this.generatorMultiply(scalar);
    }

    /**
     * Generate random scalar in [1, n-1]
     */
    static generateRandomScalar(): Buffer {
        let scalar: Buffer;
        do {
            scalar = crypto.randomBytes(32);
        } while (BigInt('0x' + scalar.toString('hex')) >= CURVE_ORDER ||
                 BigInt('0x' + scalar.toString('hex')) === 0n);
        return scalar;
    }

    /**
     * Generate random bytes
     */
    static generateRandomBytes(size: number): Buffer {
        return crypto.randomBytes(size);
    }

    /**
     * Point at infinity
     */
    static getInfinity(): ECCPoint {
        return {
            x: Buffer.alloc(32, 0),
            y: Buffer.alloc(32, 0)
        };
    }

    /**
     * Check if point is at infinity
     */
    static isInfinity(p: ECCPoint): boolean {
        return p.x.every(b => b === 0) && p.y.every(b => b === 0);
    }

    /**
     * Convert buffer to bigint
     */
    static bufferToBigInt(buf: Buffer): bigint {
        return BigInt('0x' + buf.toString('hex'));
    }

    /**
     * Convert bigint to 32-byte buffer
     */
    static bigIntToBuffer(n: bigint): Buffer {
        const hex = n.toString(16).padStart(64, '0');
        return Buffer.from(hex, 'hex');
    }

    /**
     * Check if two points are equal
     */
    static pointEquals(p1: ECCPoint, p2: ECCPoint): boolean {
        return p1.x.equals(p2.x) && p1.y.equals(p2.y);
    }
}
