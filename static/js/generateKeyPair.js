import sodium from "https://esm.run/libsodium-wrappers"

async function generateKeyPair(){
    await sodium.ready;
    const keyPair = sodium.crypto_box_keypair();
    const privKeyB64 = keyPair.privateKey;
    const pubKeyB64 = keyPair.publicKey;
    return [privKeyB64, sodium.to_base64(pubKeyB64, sodium.base64_variants.ORIGINAL)];
    }

window.generateKeyPair = generateKeyPair;