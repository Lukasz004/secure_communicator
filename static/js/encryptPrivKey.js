import sodium from "https://esm.run/libsodium-wrappers"

async function encryptPrivKey(privKey, encryptKey){
    await sodium.ready;
    const nonce = sodium.randombytes_buf(sodium.crypto_secretbox_NONCEBYTES);
    const encryptedPrivKey = sodium.crypto_secretbox_easy(
        privKey,
        nonce,
        encryptKey
    );
    return [sodium.to_base64(encryptedPrivKey, sodium.base64_variants.ORIGINAL), sodium.to_base64(nonce, sodium.base64_variants.ORIGINAL)];
}

window.encryptPrivKey = encryptPrivKey;