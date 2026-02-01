import sodium from "https://esm.run/libsodium-wrappers"

async function generateNonce(){
    await sodium.ready;
    const nonce = sodium.randombytes_buf(sodium.crypto_box_NONCEBYTES);
    return sodium.to_base64(nonce, sodium.base64_variants.URLSAFE)
}

window.generateNonce = generateNonce;