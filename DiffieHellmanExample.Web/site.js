const API_URL = 'https://localhost:44358';

// Shared key
var aesKey = null;
// Unique session Id
var sessionId = null;

(async function main() {
    document.getElementById("btnSendPublicKey").onclick = btnSendPublicKey_onClick;
    document.getElementById("btnSendMessage").onclick = btnSendMessage_onClick;
})();

async function btnSendPublicKey_onClick(e) {
    // 1. Generate ECDH key pair
    const key = await generateKey();
    const clientSpki = await exportSpki(key.publicKey);
    sessionId = generateGuid();

    // 2. Send public key to server
    const body = JSON.stringify({
        clientPublicKey: clientSpki,
        sessionId: sessionId
    });
    const response = await fetch(`${API_URL}/Crypto/Initialize`, {
        method: "POST",
        credentials: "include",
        headers: {
            "Content-Type": "application/json",
        },
        body: body,
    });
    const responseJson = await response.json();

    // 3. Import server's public key
    const serverPubKey = await importKey(responseJson.serverPublicKey);

    // 4. Generate derived key
    aesKey = await generateDeriveKey(
        key.privateKey,
        serverPubKey,
        responseJson.serverSalt,
        sessionId
    );

    // 5. Enable the button so we can send a message to the server
    document.getElementById("btnSendMessage").classList.remove('disabled');
}
async function btnSendMessage_onClick(e) {

    // 1. Send our message to the server
    const message = document.getElementById('txbMessage').value;
    const data = {
        message: message
    }

    // 2. Encrypt our request using the symmetric key
    const bodyEnc = await encryptRequest(aesKey, data);
    const body = JSON.stringify({
        iv: bodyEnc.iv,
        ciphertext: bodyEnc.ciphertext,
        sessionId: sessionId,
    });
    const response = await fetch(`${API_URL}/Crypto/SendMessage`, {
        method: "POST",
        credentials: "include",
        headers: {
            "Content-Type": "application/json",
        },
        body: body,
    });
    const responseJson = await response.json();

    // 3. Decrypt the server's response
    const decryptedBody = await decryptResponse(aesKey, responseJson);

    // 4. Display message from server
    document.getElementById('taResponse').innerText = decryptedBody.Message;
}