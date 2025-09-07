using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace DiffieHellmanExample.Cryptography
{
    internal static class CryptoHelper
    {
        internal static byte[] HKDF_SHA256(byte[] ikm, byte[] salt, byte[] info, int outputLength = 32)
        {
            if (salt == null || salt.Length == 0)
                salt = new byte[32];
            using var hmac = new HMACSHA256(salt);
            var prk = hmac.ComputeHash(ikm);

            var okm = new byte[outputLength];
            byte[] previous = new byte[0];
            int pos = 0;
            byte counter = 1;
            while (pos < outputLength)
            {
                using var hmac2 = new HMACSHA256(prk);
                hmac2.TransformBlock(previous, 0, previous.Length, previous, 0);
                if (info != null && info.Length > 0)
                    hmac2.TransformBlock(info, 0, info.Length, info, 0);
                hmac2.TransformFinalBlock(new byte[] { counter }, 0, 1);

                var t = hmac2.Hash;
                int toCopy = Math.Min(t.Length, outputLength - pos);
                Buffer.BlockCopy(t, 0, okm, pos, toCopy);

                pos += toCopy;
                previous = t;
                counter++;
            }

            return okm;
        }

        internal static (string EncryptedText, string IV, string Tag) Encrypt<T>(T model, byte[] key)
        {
            byte[] iv = new byte[12]; // 96-bit nonce
            RandomNumberGenerator.Fill(iv);

            string plaintext = JsonSerializer.Serialize(model);
            byte[] plaintextBytes = Encoding.UTF8.GetBytes(plaintext);
            byte[] ciphertext = new byte[plaintextBytes.Length];
            byte[] tag = new byte[16]; // 128-bit authentication tag

            using (var aesGcm = new AesGcm(key, tag.Length))
            {
                aesGcm.Encrypt(iv, plaintextBytes, ciphertext, tag);
            }

            return (
                Convert.ToBase64String(ciphertext),
                Convert.ToBase64String(iv),
                Convert.ToBase64String(tag)
            );
        }

        internal static T DecryptBody<T>(byte[] symKey, string ciphertextB64, string ivB64)
        {
            byte[] encryptedData = Convert.FromBase64String(ciphertextB64);

            // Separate IV, ciphertext, and tag
            int tagLength = 16; // AES-GCM standard tag length

            byte[] tag = new byte[tagLength];
            byte[] ciphertext = new byte[encryptedData.Length - tagLength];

            // Extract ciphertext
            Buffer.BlockCopy(encryptedData, 0, ciphertext, 0, ciphertext.Length);
            // Extract tag
            Buffer.BlockCopy(encryptedData, ciphertext.Length, tag, 0, tagLength);

            // Decrypt it using the symmetric key
            var result = Decrypt(ciphertext, ivB64, tag, symKey);

            return JsonSerializer.Deserialize<T>(result, new JsonSerializerOptions
            {
                PropertyNameCaseInsensitive = true
            });
        }

        private static string Decrypt(byte[] ciphertext, string base64IV, byte[] tag, byte[] key)
        {
            byte[] iv = Convert.FromBase64String(base64IV);
            byte[] plaintext = new byte[ciphertext.Length];

            using (var aesGcm = new AesGcm(key, tag.Length))
                aesGcm.Decrypt(iv, ciphertext, tag, plaintext);

            return Encoding.UTF8.GetString(plaintext);
        }
    }
}
