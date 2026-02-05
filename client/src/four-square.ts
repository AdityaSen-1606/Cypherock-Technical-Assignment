/**
 * Lagrange's Four Square Theorem implementation
 * Decomposes any non-negative integer n into sum of four squares:
 * n = x0^2 + x1^2 + x2^2 + x3^2
 */
export class FourSquare {
    /**
     * Find four squares that sum to n
     * Uses a simple brute-force algorithm suitable for range proof values
     */
    static decompose(n: bigint): [bigint, bigint, bigint, bigint] {
        if (n < 0n) {
            throw new Error('Cannot decompose negative numbers');
        }
        if (n === 0n) {
            return [0n, 0n, 0n, 0n];
        }

        const sqrtN = this.isqrt(n);

        // Try to find decomposition starting from largest possible values
        for (let x0 = sqrtN; x0 >= 0n; x0--) {
            const remainder1 = n - x0 * x0;
            if (remainder1 < 0n) continue;

            const sqrtR1 = this.isqrt(remainder1);
            for (let x1 = this.min(sqrtR1, x0); x1 >= 0n; x1--) {
                const remainder2 = remainder1 - x1 * x1;
                if (remainder2 < 0n) continue;

                const sqrtR2 = this.isqrt(remainder2);
                for (let x2 = this.min(sqrtR2, x1); x2 >= 0n; x2--) {
                    const remainder3 = remainder2 - x2 * x2;
                    if (remainder3 < 0n) continue;

                    const x3 = this.isqrt(remainder3);
                    if (x3 * x3 === remainder3) {
                        // Found valid decomposition
                        // Verify: x0^2 + x1^2 + x2^2 + x3^2 = n
                        const sum = x0*x0 + x1*x1 + x2*x2 + x3*x3;
                        if (sum === n) {
                            return [x0, x1, x2, x3];
                        }
                    }
                }
            }
        }

        throw new Error(`Could not decompose ${n} into four squares`);
    }

    /**
     * Integer square root using Newton's method
     */
    static isqrt(n: bigint): bigint {
        if (n < 0n) throw new Error('Square root of negative number');
        if (n < 2n) return n;

        let x = n;
        let y = (x + 1n) / 2n;
        while (y < x) {
            x = y;
            y = (x + n / x) / 2n;
        }
        return x;
    }

    /**
     * Minimum of two bigints
     */
    private static min(a: bigint, b: bigint): bigint {
        return a < b ? a : b;
    }

    /**
     * Verify a decomposition is correct
     */
    static verify(n: bigint, decomposition: [bigint, bigint, bigint, bigint]): boolean {
        const [x0, x1, x2, x3] = decomposition;
        return x0*x0 + x1*x1 + x2*x2 + x3*x3 === n;
    }
}
