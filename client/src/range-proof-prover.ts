import { CryptoUtils, ECCPoint } from './crypto-utils';
import { FourSquare } from './four-square';

// Curve order for secp256k1
const CURVE_ORDER = BigInt('0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141');

export interface PedersenCommitment {
    point: ECCPoint;
}

export interface FourSquareCommitments {
    c0: PedersenCommitment;
    c1: PedersenCommitment;
    c2: PedersenCommitment;
    c3: PedersenCommitment;
}

export interface RangeBoundCommitments {
    cUpper: PedersenCommitment;  // (b - x) * G - r * H
    cLower: PedersenCommitment;  // (x - a) * G + r * H
}

export interface RangeProof {
    minValue: bigint;
    maxValue: bigint;
    bitLength: number;
    valueCommitment: PedersenCommitment;
    squareCommitments: FourSquareCommitments;
    boundCommitments: RangeBoundCommitments;
}

export class RangeProofProver {
    private secretValue: bigint;
    private minValue: bigint;
    private maxValue: bigint;
    private bitLength: number;
    private blindingFactor: bigint;

    constructor(
        secretValue: bigint,
        minValue: bigint,
        maxValue: bigint,
        bitLength: number
    ) {
        this.secretValue = secretValue;
        this.minValue = minValue;
        this.maxValue = maxValue;
        this.bitLength = bitLength;

        // Generate random blinding factor
        const rBuf = CryptoUtils.generateRandomScalar();
        this.blindingFactor = CryptoUtils.bufferToBigInt(rBuf);

        // Validate that v is in range
        if (secretValue < minValue || secretValue > maxValue) {
            throw new Error(`Secret value ${secretValue} out of range [${minValue}, ${maxValue}]`);
        }
        const maxAllowed = (1n << BigInt(bitLength)) - 1n;
        if (secretValue > maxAllowed) {
            throw new Error(`Secret value exceeds bit length`);
        }
    }

    generateProof(): RangeProof {
        console.log('\n=== Generating Range Proof ===');
        console.log(`Secret value: ${this.secretValue} (will not be revealed)`);
        console.log(`Range: [${this.minValue}, ${this.maxValue}]`);
        console.log(`Bit length: ${this.bitLength}`);

        const G = CryptoUtils.getGeneratorG();
        const H = CryptoUtils.getGeneratorH();
        const r = this.blindingFactor;

        // Main commitment: C = v * G + r * H
        console.log('Creating main commitment C = v*G + r*H...');
        const vG = CryptoUtils.generatorMultiply(this.secretValue);
        const rH = CryptoUtils.scalarMultiply(r, H);
        const valueCommitment: PedersenCommitment = {
            point: CryptoUtils.pointAdd(vG, rH)
        };

        // Four square decomposition
        console.log('Computing four-square decomposition...');
        const [x0, x1, x2, x3] = FourSquare.decompose(this.secretValue);
        console.log(`Decomposition: ${this.secretValue} = ${x0}^2 + ${x1}^2 + ${x2}^2 + ${x3}^2`);

        // Verify decomposition
        if (!FourSquare.verify(this.secretValue, [x0, x1, x2, x3])) {
            throw new Error('Four square decomposition verification failed');
        }

        // Generate random blinding factors for each commitment
        console.log('Generating blinding factors...');
        const r0 = CryptoUtils.bufferToBigInt(CryptoUtils.generateRandomScalar());
        const r1 = CryptoUtils.bufferToBigInt(CryptoUtils.generateRandomScalar());
        const r2 = CryptoUtils.bufferToBigInt(CryptoUtils.generateRandomScalar());
        // r3 is chosen such that r0 + r1 + r2 + r3 = r (mod n)
        const r3 = this.modSubtract(this.modSubtract(this.modSubtract(r, r0), r1), r2);

        // Verify: r0 + r1 + r2 + r3 = r (mod n)
        const rSum = this.modAdd(this.modAdd(this.modAdd(r0, r1), r2), r3);
        if (rSum !== r % CURVE_ORDER) {
            throw new Error('Blinding factor sum mismatch');
        }

        // Create four square commitments: Ci = (xi^2) * G + ri * H
        console.log('Creating four-square commitments...');
        const squareCommitments = this.createFourSquareCommitments(
            [x0, x1, x2, x3],
            [r0, r1, r2, r3],
            H
        );

        // Create range bound commitments
        // c_upper = (b - x) * G - r * H
        // c_lower = (x - a) * G + r * H
        console.log('Creating range bound commitments...');
        const boundCommitments = this.createRangeBoundCommitments(
            this.secretValue,
            this.minValue,
            this.maxValue,
            r,
            H
        );

        console.log('Range proof generated successfully\n');

        return {
            minValue: this.minValue,
            maxValue: this.maxValue,
            bitLength: this.bitLength,
            valueCommitment,
            squareCommitments,
            boundCommitments
        };
    }

    private createFourSquareCommitments(
        squares: [bigint, bigint, bigint, bigint],
        blindings: [bigint, bigint, bigint, bigint],
        H: ECCPoint
    ): FourSquareCommitments {
        const commitments: PedersenCommitment[] = [];

        for (let i = 0; i < 4; i++) {
            const xiSquared = squares[i] * squares[i];
            const xiG = CryptoUtils.generatorMultiply(xiSquared);
            const riH = CryptoUtils.scalarMultiply(blindings[i], H);
            commitments.push({
                point: CryptoUtils.pointAdd(xiG, riH)
            });
        }

        return {
            c0: commitments[0],
            c1: commitments[1],
            c2: commitments[2],
            c3: commitments[3]
        };
    }

    private createRangeBoundCommitments(
        x: bigint,
        a: bigint,
        b: bigint,
        r: bigint,
        H: ECCPoint
    ): RangeBoundCommitments {
        // c_upper = (b - x) * G - r * H = (b - x) * G + (-r) * H
        const bMinusX = b - x;
        const negR = this.modNegate(r);
        const cUpper_vG = CryptoUtils.generatorMultiply(bMinusX);
        const cUpper_rH = CryptoUtils.scalarMultiply(negR, H);
        const cUpper: PedersenCommitment = {
            point: CryptoUtils.pointAdd(cUpper_vG, cUpper_rH)
        };

        // c_lower = (x - a) * G + r * H
        const xMinusA = x - a;
        const cLower_vG = CryptoUtils.generatorMultiply(xMinusA);
        const cLower_rH = CryptoUtils.scalarMultiply(r, H);
        const cLower: PedersenCommitment = {
            point: CryptoUtils.pointAdd(cLower_vG, cLower_rH)
        };

        return { cUpper, cLower };
    }

    // Modular arithmetic helpers
    private modAdd(a: bigint, b: bigint): bigint {
        return ((a % CURVE_ORDER) + (b % CURVE_ORDER)) % CURVE_ORDER;
    }

    private modSubtract(a: bigint, b: bigint): bigint {
        return ((a % CURVE_ORDER) - (b % CURVE_ORDER) + CURVE_ORDER) % CURVE_ORDER;
    }

    private modNegate(a: bigint): bigint {
        return (CURVE_ORDER - (a % CURVE_ORDER)) % CURVE_ORDER;
    }
}
