import * as net from 'net';

export class TcpClient {
    private socket: net.Socket | null = null;
    private host: string;
    private port: number;
    private receiveBuffer: Buffer = Buffer.alloc(0);
    private messageQueue: Buffer[] = [];
    private resolvers: Array<(value: Buffer) => void> = [];

    constructor(host: string, port: number) {
        this.host = host;
        this.port = port;
    }

    connect(): Promise<void> {
        return new Promise((resolve, reject) => {
            this.socket = new net.Socket();

            this.socket.on('connect', () => {
                console.log(`Connected to server at ${this.host}:${this.port}`);
                resolve();
            });

            this.socket.on('data', (data: Buffer) => {
                this.handleData(data);
            });

            this.socket.on('error', (err) => {
                console.error('Socket error:', err.message);
                reject(err);
            });

            this.socket.on('close', () => {
                console.log('Connection closed');
            });

            this.socket.connect(this.port, this.host);
        });
    }

    disconnect(): void {
        if (this.socket) {
            this.socket.destroy();
            this.socket = null;
        }
    }

    /**
     * Send a message (will be length-prefixed automatically)
     */
    send(data: Buffer): Promise<void> {
        return new Promise((resolve, reject) => {
            if (!this.socket) {
                reject(new Error('Not connected'));
                return;
            }

            // Frame the message with 4-byte big-endian length prefix
            const framed = this.frameMessage(data);

            this.socket.write(framed, (err) => {
                if (err) {
                    reject(err);
                } else {
                    resolve();
                }
            });
        });
    }

    /**
     * Wait for and receive the next complete message
     */
    receive(): Promise<Buffer> {
        return new Promise((resolve) => {
            // Check if we already have a message queued
            if (this.messageQueue.length > 0) {
                resolve(this.messageQueue.shift()!);
                return;
            }

            // Wait for next message
            this.resolvers.push(resolve);
        });
    }

    /**
     * Send a message and wait for a response
     */
    async sendAndReceive(data: Buffer): Promise<Buffer> {
        await this.send(data);
        return this.receive();
    }

    private handleData(data: Buffer): void {
        // Append to receive buffer
        this.receiveBuffer = Buffer.concat([this.receiveBuffer, data]);

        // Process complete messages
        while (this.receiveBuffer.length >= 4) {
            // Read length prefix (big-endian)
            const msgLength = this.receiveBuffer.readUInt32BE(0);

            if (this.receiveBuffer.length < 4 + msgLength) {
                // Not enough data yet
                break;
            }

            // Extract message
            const message = this.receiveBuffer.slice(4, 4 + msgLength);

            // Remove processed data from buffer
            this.receiveBuffer = this.receiveBuffer.slice(4 + msgLength);

            // Deliver message
            this.deliverMessage(message);
        }
    }

    private deliverMessage(message: Buffer): void {
        if (this.resolvers.length > 0) {
            const resolver = this.resolvers.shift()!;
            resolver(message);
        } else {
            this.messageQueue.push(message);
        }
    }

    private frameMessage(data: Buffer): Buffer {
        const lengthBuf = Buffer.alloc(4);
        lengthBuf.writeUInt32BE(data.length, 0);
        return Buffer.concat([lengthBuf, data]);
    }
}
