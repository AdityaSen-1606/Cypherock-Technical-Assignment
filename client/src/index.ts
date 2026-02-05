import * as path from 'path';
import { TcpClient } from './tcp-client';
import { KeyManager } from './key-manager';
import { MessageHandler } from './message-handler';
import { RangeProofProver } from './range-proof-prover';

async function main() {
    console.log('========================================');
    console.log('  Cypherock Range Proof Client');
    console.log('========================================\n');

    // Parse command line arguments
    const args = process.argv.slice(2);
    let host = '127.0.0.1';
    let port = 8080;
    let keysPath = path.join(__dirname, '../../keys/client_keys.json');
    let secretValue = 42n;
    let minValue = 0n;
    let maxValue = 255n;
    let bitLength = 8;

    for (let i = 0; i < args.length; i++) {
        switch (args[i]) {
            case '-h':
            case '--host':
                host = args[++i];
                break;
            case '-p':
            case '--port':
                port = parseInt(args[++i]);
                break;
            case '-k':
            case '--keys':
                keysPath = args[++i];
                break;
            case '-v':
            case '--value':
                secretValue = BigInt(args[++i]);
                break;
            case '--min':
                minValue = BigInt(args[++i]);
                break;
            case '--max':
                maxValue = BigInt(args[++i]);
                break;
            case '-n':
            case '--bits':
                bitLength = parseInt(args[++i]);
                break;
            case '--help':
                printUsage();
                return;
        }
    }

    // Load keys
    const keyManager = new KeyManager();
    try {
        keyManager.loadFromFile(keysPath);
    } catch (err) {
        console.error(`Failed to load keys from ${keysPath}:`, err);
        process.exit(1);
    }

    // Load protocol buffer definitions
    const messageHandler = new MessageHandler(keyManager);
    const protoPath = path.join(__dirname, '../../proto/messages.proto');
    try {
        await messageHandler.loadProto(protoPath);
    } catch (err) {
        console.error(`Failed to load proto file from ${protoPath}:`, err);
        process.exit(1);
    }

    // Connect to server
    const client = new TcpClient(host, port);
    try {
        await client.connect();
    } catch (err) {
        console.error('Failed to connect to server:', err);
        process.exit(1);
    }

    try {
        // === AUTHENTICATION PHASE ===
        console.log('\n--- Authentication Phase ---');

        // Step 1: Send AuthRequest
        console.log('Sending AuthRequest...');
        const authRequest = messageHandler.createAuthRequest();
        await client.send(authRequest);

        // Step 2: Receive AuthChallenge and send AuthResponse
        console.log('Waiting for AuthChallenge...');
        const challengeData = await client.receive();
        const challengeResult = messageHandler.handleAuthChallenge(challengeData);

        if (!challengeResult.success) {
            console.error('Authentication failed:', challengeResult.error);
            client.disconnect();
            process.exit(1);
        }

        console.log('Sending AuthResponse...');
        await client.send(challengeResult.response);

        // Step 3: Receive AuthResult
        console.log('Waiting for AuthResult...');
        const authResultData = await client.receive();
        const authResult = messageHandler.handleAuthResult(authResultData);

        if (!authResult.success) {
            console.error('Authentication failed:', authResult.message);
            client.disconnect();
            process.exit(1);
        }

        console.log('\n========================================');
        console.log('  AUTHENTICATION SUCCESSFUL');
        console.log(`  ${authResult.message}`);
        console.log('========================================\n');

        // === RANGE PROOF PHASE ===
        console.log('--- Range Proof Phase ---');

        // Generate range proof
        const prover = new RangeProofProver(secretValue, minValue, maxValue, bitLength);
        const proof = prover.generateProof();

        // Send range proof request
        console.log('Sending RangeProofRequest...');
        const proofRequest = messageHandler.createRangeProofRequest(proof);
        await client.send(proofRequest);

        // Receive response
        console.log('Waiting for RangeProofResponse...');
        const proofResponseData = await client.receive();
        const proofResult = messageHandler.handleRangeProofResponse(proofResponseData);

        console.log('\n========================================');
        if (proofResult.valid) {
            console.log('  RANGE PROOF VERIFIED');
            console.log(`  Range: [${proofResult.verifiedMin}, ${proofResult.verifiedMax}]`);
            console.log(`  Bit length: ${proofResult.verifiedBitLength}`);
            console.log('  (Secret value was NOT revealed)');
        } else {
            console.log('  RANGE PROOF FAILED');
            console.log(`  ${proofResult.message}`);
        }
        console.log('========================================\n');

    } catch (err) {
        console.error('Error during communication:', err);
    } finally {
        client.disconnect();
    }
}

function printUsage() {
    console.log('Usage: npx ts-node src/index.ts [options]');
    console.log('Options:');
    console.log('  -h, --host <host>    Server host (default: 127.0.0.1)');
    console.log('  -p, --port <port>    Server port (default: 8080)');
    console.log('  -k, --keys <path>    Path to client keys file');
    console.log('  -v, --value <n>      Secret value to prove (default: 42)');
    console.log('  --min <n>            Minimum range value (default: 0)');
    console.log('  --max <n>            Maximum range value (default: 255)');
    console.log('  -n, --bits <n>       Bit length (default: 8)');
    console.log('  --help               Show this help message');
}

main().catch(console.error);
