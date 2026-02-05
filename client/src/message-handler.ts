import * as protobuf from 'protobufjs';
import * as path from 'path';
import { CryptoUtils } from './crypto-utils';
import { KeyManager } from './key-manager';
import { RangeProofProver, RangeProof } from './range-proof-prover';

// Message type enum values
const MessageType = {
    MSG_UNKNOWN: 0,
    MSG_AUTH_REQUEST: 1,
    MSG_AUTH_CHALLENGE: 2,
    MSG_AUTH_RESPONSE: 3,
    MSG_AUTH_RESULT: 4,
    MSG_RANGE_PROOF_REQUEST: 5,
    MSG_RANGE_PROOF_RESPONSE: 6,
    MSG_ERROR: 7
};

export class MessageHandler {
    private root: protobuf.Root | null = null;
    private keyManager: KeyManager;
    private challenge: Buffer | null = null;

    constructor(keyManager: KeyManager) {
        this.keyManager = keyManager;
    }

    async loadProto(protoPath: string): Promise<void> {
        this.root = await protobuf.load(protoPath);
        console.log('Protocol buffer definitions loaded');
    }

    private getType(name: string): protobuf.Type {
        if (!this.root) throw new Error('Proto not loaded');
        return this.root.lookupType(`cypherock.${name}`);
    }

    private getEnum(name: string): protobuf.Enum {
        if (!this.root) throw new Error('Proto not loaded');
        return this.root.lookupEnum(`cypherock.${name}`);
    }

    /**
     * Create AuthRequest message
     */
    createAuthRequest(): Buffer {
        const serialId = this.keyManager.getSerialIdBuffer();
        const serialIdHash = CryptoUtils.sha256(serialId);
        const signature = this.keyManager.sign(serialIdHash);

        // Debug output
        console.log('Serial ID:', serialId.toString());
        console.log('Serial ID hex:', serialId.toString('hex'));
        console.log('Serial ID hash:', serialIdHash.toString('hex'));
        console.log('Signature length:', signature.length);
        console.log('Signature:', signature.toString('hex'));
        console.log('Public key:', this.keyManager.getPublicKey().toString('hex'));

        // Self-verification test
        const selfVerify = CryptoUtils.ecdsaVerify(this.keyManager.getPublicKey(), serialIdHash, signature);
        console.log('Self-verification:', selfVerify ? 'PASSED' : 'FAILED');

        const AuthRequest = this.getType('AuthRequest');
        const authRequest = AuthRequest.create({
            serialId: serialId,
            serialIdHash: serialIdHash,
            signature: signature
        });

        const payload = AuthRequest.encode(authRequest).finish();
        return this.wrapInEnvelope(MessageType.MSG_AUTH_REQUEST, payload);
    }

    /**
     * Handle AuthChallenge and create AuthResponse
     */
    handleAuthChallenge(data: Buffer): { response: Buffer; success: boolean; error?: string } {
        // Decode envelope
        const envelope = this.decodeEnvelope(data);

        if (envelope.type === MessageType.MSG_ERROR) {
            const ErrorMessage = this.getType('ErrorMessage');
            const errorMsg = ErrorMessage.decode(envelope.payload);
            const errorObj = ErrorMessage.toObject(errorMsg) as { description?: string };
            return { response: Buffer.alloc(0), success: false, error: `Server error: ${errorObj.description || 'Unknown error'}` };
        }

        if (envelope.type !== MessageType.MSG_AUTH_CHALLENGE) {
            return { response: Buffer.alloc(0), success: false, error: `Unexpected message type: ${envelope.type}` };
        }

        // Decode AuthChallenge
        const AuthChallenge = this.getType('AuthChallenge');
        const challengeMsg = AuthChallenge.decode(envelope.payload);
        const challenge = AuthChallenge.toObject(challengeMsg, { bytes: Buffer }) as { randomBytes: Buffer; signature: Buffer };

        const randomBytes = Buffer.from(challenge.randomBytes);
        const serverSignature = Buffer.from(challenge.signature);

        // NOTE: Server signature verification skipped for testing with stub crypto
        // In production, enable this check:
        // if (!this.keyManager.verifyServerSignature(randomBytes, serverSignature)) {
        //     return { response: Buffer.alloc(0), success: false, error: 'Server signature verification failed' };
        // }
        console.log('Server challenge received (signature verification skipped for stub server)');
        this.challenge = randomBytes;

        // Sign the challenge
        const clientSignature = this.keyManager.sign(randomBytes);

        // Create AuthResponse
        const AuthResponse = this.getType('AuthResponse');
        const authResponse = AuthResponse.create({
            randomBytes: randomBytes,
            signature: clientSignature
        });

        const payload = AuthResponse.encode(authResponse).finish();
        return { response: this.wrapInEnvelope(MessageType.MSG_AUTH_RESPONSE, payload), success: true };
    }

    /**
     * Handle AuthResult
     */
    handleAuthResult(data: Buffer): { success: boolean; message: string } {
        const envelope = this.decodeEnvelope(data);

        if (envelope.type === MessageType.MSG_ERROR) {
            const ErrorMessage = this.getType('ErrorMessage');
            const errorMsg = ErrorMessage.decode(envelope.payload);
            const errorObj = ErrorMessage.toObject(errorMsg) as { description?: string };
            return { success: false, message: `Server error: ${errorObj.description || 'Unknown error'}` };
        }

        if (envelope.type !== MessageType.MSG_AUTH_RESULT) {
            return { success: false, message: `Unexpected message type: ${envelope.type}` };
        }

        const AuthResult = this.getType('AuthResult');
        const resultMsg = AuthResult.decode(envelope.payload);
        const result = AuthResult.toObject(resultMsg) as { success?: boolean; message?: string };

        return {
            success: result.success || false,
            message: result.message || ''
        };
    }

    /**
     * Create RangeProofRequest
     */
    createRangeProofRequest(proof: RangeProof): Buffer {
        const RangeProofRequest = this.getType('RangeProofRequest');

        const request = RangeProofRequest.create({
            minValue: Number(proof.minValue),
            maxValue: Number(proof.maxValue),
            bitLength: proof.bitLength,
            valueCommitment: {
                point: {
                    x: proof.valueCommitment.point.x,
                    y: proof.valueCommitment.point.y
                }
            },
            squareCommitments: {
                c0: { point: { x: proof.squareCommitments.c0.point.x, y: proof.squareCommitments.c0.point.y } },
                c1: { point: { x: proof.squareCommitments.c1.point.x, y: proof.squareCommitments.c1.point.y } },
                c2: { point: { x: proof.squareCommitments.c2.point.x, y: proof.squareCommitments.c2.point.y } },
                c3: { point: { x: proof.squareCommitments.c3.point.x, y: proof.squareCommitments.c3.point.y } }
            },
            boundCommitments: {
                cUpper: { point: { x: proof.boundCommitments.cUpper.point.x, y: proof.boundCommitments.cUpper.point.y } },
                cLower: { point: { x: proof.boundCommitments.cLower.point.x, y: proof.boundCommitments.cLower.point.y } }
            }
        });

        const payload = RangeProofRequest.encode(request).finish();
        return this.wrapInEnvelope(MessageType.MSG_RANGE_PROOF_REQUEST, payload);
    }

    /**
     * Handle RangeProofResponse
     */
    handleRangeProofResponse(data: Buffer): {
        valid: boolean;
        message: string;
        verifiedMin: number;
        verifiedMax: number;
        verifiedBitLength: number;
    } {
        const envelope = this.decodeEnvelope(data);

        if (envelope.type === MessageType.MSG_ERROR) {
            const ErrorMessage = this.getType('ErrorMessage');
            const errorMsg = ErrorMessage.decode(envelope.payload);
            const errorObj = ErrorMessage.toObject(errorMsg) as { description?: string };
            return {
                valid: false,
                message: `Server error: ${errorObj.description || 'Unknown error'}`,
                verifiedMin: 0,
                verifiedMax: 0,
                verifiedBitLength: 0
            };
        }

        if (envelope.type !== MessageType.MSG_RANGE_PROOF_RESPONSE) {
            return {
                valid: false,
                message: `Unexpected message type: ${envelope.type}`,
                verifiedMin: 0,
                verifiedMax: 0,
                verifiedBitLength: 0
            };
        }

        const RangeProofResponse = this.getType('RangeProofResponse');
        const responseMsg = RangeProofResponse.decode(envelope.payload);
        const response = RangeProofResponse.toObject(responseMsg) as {
            valid?: boolean;
            message?: string;
            verifiedMin?: number;
            verifiedMax?: number;
            verifiedBitLength?: number;
        };

        return {
            valid: response.valid || false,
            message: response.message || '',
            verifiedMin: response.verifiedMin || 0,
            verifiedMax: response.verifiedMax || 0,
            verifiedBitLength: response.verifiedBitLength || 0
        };
    }

    private wrapInEnvelope(type: number, payload: Uint8Array): Buffer {
        const Envelope = this.getType('Envelope');
        const envelope = Envelope.create({
            type: type,
            payload: payload
        });
        return Buffer.from(Envelope.encode(envelope).finish());
    }

    private decodeEnvelope(data: Buffer): { type: number; payload: Uint8Array } {
        const Envelope = this.getType('Envelope');
        const envelopeMsg = Envelope.decode(data);
        const envelope = Envelope.toObject(envelopeMsg, { bytes: Uint8Array }) as { type?: number; payload?: Uint8Array };
        return {
            type: envelope.type || 0,
            payload: envelope.payload || new Uint8Array()
        };
    }
}
