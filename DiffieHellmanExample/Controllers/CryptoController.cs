using System.Security.Cryptography;
using System.Text;
using DiffieHellmanExample.Cryptography;
using Microsoft.AspNetCore.Mvc;

namespace DiffieHellmanExample.Controllers
{
    [ApiController]
    [Route("[controller]")]
    public class CryptoController : ControllerBase
    {
        #region Private Fields
        private readonly ILogger<CryptoController> _logger;
        #endregion

        #region Constructor
        public CryptoController(ILogger<CryptoController> logger)
        {
            _logger = logger;
        }
        #endregion

        #region Action Results
        [HttpPost("Initialize")]
        public IActionResult Initialize(GenerateKeyRequestModel request)
        {
            try
            {
                byte[] spki;
                var salt = RandomNumberGenerator.GetBytes(16);

                using (var server = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256))
                using (var client = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256))
                {
                    // Export server public key to send to client
                    spki = server.PublicKey.ExportSubjectPublicKeyInfo();

                    // Import client public key
                    var clientSpki = Convert.FromBase64String(request.ClientPublicKey);
                    client.ImportSubjectPublicKeyInfo(clientSpki, out _);

                    // Create derived secret
                    var serverParams = server.ExportParameters(true);
                    var clientParams = client.ExportParameters(false);
                    var sharedSecret = P256Ecdh.DeriveSharedSecret(serverParams.D, clientParams.Q.X, clientParams.Q.Y);

                    // Create shared key
                    var key = CryptoHelper.HKDF_SHA256(sharedSecret, salt, Encoding.UTF8.GetBytes(request.SessionId));

                    // Persist key in a session
                    SessionManager.SetKey(HttpContext, request.SessionId, key);
                }

                // Server public key
                var spkiB64 = Convert.ToBase64String(spki);
                var saltB64 = Convert.ToBase64String(salt);

                return Ok(new
                {
                    success = true,
                    serverPublicKey = spkiB64,
                    serverSalt = saltB64
                });
            }
            catch (Exception ex)
            {
                return Ok(new
                {
                    success = false,
                    message = ex.Message
                });
            }
        }

        [HttpPost("SendMessage")]
        public IActionResult Message(EncyptedMessageRequestModel body)
        {
            try
            {
                // Fetch the key from the session
                var key = SessionManager.GetKey(HttpContext, body.SessionId);
                if (!key.Item1)
                    return Unauthorized(new { success = false, message = "Session has expired." });

                // Decrypt the request body using the symmetric key
                var decrypted = CryptoHelper.DecryptBody<MessageModel>(key.Item2, body.Ciphertext, body.IV);

                // Encrypt our message and send it back to the client
                var model = CryptoHelper.Encrypt(new MessageModel
                {
                    Message = $"Hello! Is this what you sent?: \"{decrypted.Message}\""
                }, key.Item2);

                return Ok(new
                {
                    success = true,
                    data = new
                    {
                        iv = model.IV,
                        ciphertext = model.EncryptedText,
                        tag = model.Tag
                    }
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex.Message);

                return BadRequest(new { success = false, message = "Failed to decrypt message." });
            }
        }
        #endregion

        #region Models
        public class GenerateKeyRequestModel
        {
            public string SessionId { get; set; }
            public string ClientPublicKey { get; set; }
        }

        public class EncyptedMessageRequestModel
        {
            public string SessionId { get; set; }
            public string IV { get; set; }
            public string Ciphertext { get; set; }
        }

        public class MessageModel
        {
            public string Message { get; set; }
        }
        #endregion
    }
}