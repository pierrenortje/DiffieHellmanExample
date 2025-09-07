using System.Numerics;

namespace DiffieHellmanExample.Cryptography
{
    internal static class P256Ecdh
    {
        // P-256 parameters
        private static readonly BigInteger Prime = BigIntFromHex("FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF");
        private static readonly BigInteger A = BigIntFromHex("FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC");

        public static byte[] DeriveSharedSecret(byte[] privateKeyD, byte[] peerQx, byte[] peerQy)
        {
            // Convert inputs to BigInteger (big-endian, unsigned)
            var d = new BigInteger(privateKeyD, isUnsigned: true, isBigEndian: true);
            var Qx = new BigInteger(peerQx, isUnsigned: true, isBigEndian: true);
            var Qy = new BigInteger(peerQy, isUnsigned: true, isBigEndian: true);

            var Q = new ECPoint(Qx, Qy);
            var S = ScalarMultiply(Q, d);

            // X coordinate as 32-byte big-endian padded
            var xBytes = S.X.ToByteArray(isUnsigned: true, isBigEndian: true);
            if (xBytes.Length < 32)
            {
                var padded = new byte[32];
                Buffer.BlockCopy(xBytes, 0, padded, 32 - xBytes.Length, xBytes.Length);
                xBytes = padded;
            }
            return xBytes;
        }

        // Elliptic curve point for P-256
        private record struct ECPoint(BigInteger X, BigInteger Y);

        // Point addition (affine coordinates)
        private static ECPoint Add(ECPoint p, ECPoint q)
        {
            if (IsInfinity(p)) return q;
            if (IsInfinity(q)) return p;

            if (p.X == q.X)
            {
                if ((p.Y + q.Y) % Prime == 0) return Infinity();
                return Double(p);
            }

            var lambda = Mod((q.Y - p.Y) * ModInverse(q.X - p.X, Prime), Prime);
            var xr = Mod(lambda * lambda - p.X - q.X, Prime);
            var yr = Mod(lambda * (p.X - xr) - p.Y, Prime);
            return new ECPoint(xr, yr);
        }

        // Point doubling
        private static ECPoint Double(ECPoint p)
        {
            if (IsInfinity(p)) return p;

            var lambda = Mod((3 * p.X * p.X + A) * ModInverse(2 * p.Y, Prime), Prime);
            var xr = Mod(lambda * lambda - 2 * p.X, Prime);
            var yr = Mod(lambda * (p.X - xr) - p.Y, Prime);
            return new ECPoint(xr, yr);
        }

        // Scalar multiplication using double-and-add
        private static ECPoint ScalarMultiply(ECPoint p, BigInteger k)
        {
            var result = Infinity();
            var addend = p;

            while (k > 0)
            {
                if (!k.IsEven) result = Add(result, addend);
                addend = Double(addend);
                k >>= 1;
            }
            return result;
        }

        // Helpers
        private static bool IsInfinity(ECPoint p) => p.X.IsZero && p.Y.IsZero;
        private static ECPoint Infinity() => new(BigInteger.Zero, BigInteger.Zero);

        private static BigInteger Mod(BigInteger x, BigInteger m)
        {
            var r = x % m;
            return r.Sign < 0 ? r + m : r;
        }

        private static BigInteger ModInverse(BigInteger x, BigInteger m)
        {
            return BigInteger.ModPow(x, m - 2, m); // works for prime m
        }

        private static BigInteger BigIntFromHex(string hex)
        {
            return new BigInteger(Convert.FromHexString(hex), isUnsigned: true, isBigEndian: true);
        }
    }
}
