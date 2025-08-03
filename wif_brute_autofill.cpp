#include <iostream>
#include <fstream>
#include <vector>
#include <string>
#include <ctime>
#include <cmath> // for pow()
#include <openssl/ripemd.h> // for RIPEMD160
#include <openssl/ec.h>
#include <openssl/obj_mac.h>
#include <openssl/sha.h>
#include "base58.h" // You need to implement or import this
#include "hash/sha256.h"
#include "hash/sha512.h"
#include "hash/ripemd160.h" 

const std::string BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const std::string target_partial_wif = "KzAq????Gzxe5bCRZhiS5sEGMpmcRZdpAhmWLRfMmutGmPHtjVob"; //Kw??????????5bCRZhiS5sEGMpmcRZdpAhmWLRfMmutGmPHtjVob
const std::string range_start = "KzAq1111111";  // KwDiB111111
const std::string range_end   = "Kzzzzzzzzzz";
const std::string progress_file = "progress5.txt";
const std::string found_file = "found5.txt";

std::string sha256(const std::string &data) {
    unsigned char hash[SHA256_DIGEST_LENGTH];
    SHA256(reinterpret_cast<const unsigned char *>(data.c_str()), data.size(), hash);
    return std::string(reinterpret_cast<char*>(hash), SHA256_DIGEST_LENGTH);
}

std::string ripemd160(const std::string &data) {
    unsigned char hash[RIPEMD160_DIGEST_LENGTH];
    RIPEMD160(reinterpret_cast<const unsigned char *>(data.c_str()), data.size(), hash);
    return std::string(reinterpret_cast<char*>(hash), RIPEMD160_DIGEST_LENGTH);
}

//--------------------------------------------------------------------------------------------

bool wif_to_private_key(const std::string& wif, std::string& priv_out) {
    std::vector<unsigned char> decoded;
    if (!DecodeBase58(wif, decoded)) return false;
    
    // Check WIF length (should be 38 bytes for uncompressed, 37 for compressed)
    if (decoded.size() != 38 && decoded.size() != 37) return false;
    
    // Check version byte (0x80 for mainnet)
    if (decoded[0] != 0x80) return false;
    
    // Extract payload and checksum
    std::vector<unsigned char> payload(decoded.begin(), decoded.end() - 4);
    std::vector<unsigned char> checksum(decoded.end() - 4, decoded.end());
    
    // Compute checksum
    std::vector<unsigned char> hash1, hash2;
    hash1.resize(SHA256_DIGEST_LENGTH);
    hash2.resize(SHA256_DIGEST_LENGTH);
    
    SHA256(&payload[0], payload.size(), &hash1[0]);
    SHA256(&hash1[0], hash1.size(), &hash2[0]);
    
    // Verify checksum
    if (memcmp(&hash2[0], &checksum[0], 4) != 0) {
        return false; 
    }
    
    // Strip version byte and checksum to get private key
    priv_out.assign(decoded.begin() + 1, decoded.end() - (decoded.size() == 38 ? 5 : 4));
    return true;
}

//----------------------------------------------------------------------------------
struct AddressPair {
    std::string compressed;
    std::string uncompressed;
};

AddressPair private_key_to_addresses(const std::string& priv_key_bytes) {
    AddressPair addresses;
    
    EC_KEY *key = EC_KEY_new_by_curve_name(NID_secp256k1);
    BIGNUM *priv = BN_bin2bn((const unsigned char*)priv_key_bytes.c_str(), priv_key_bytes.size(), NULL);
    EC_KEY_set_private_key(key, priv);

    const EC_GROUP *group = EC_KEY_get0_group(key);
    EC_POINT *pub_key = EC_POINT_new(group);
    EC_POINT_mul(group, pub_key, priv, NULL, NULL, NULL);

    // Uncompressed public key
    EC_KEY_set_public_key(key, pub_key);
    EC_KEY_set_conv_form(key, POINT_CONVERSION_UNCOMPRESSED);
    unsigned char *pub_uncompressed = NULL;
    int len_uncompressed = i2o_ECPublicKey(key, &pub_uncompressed);
    std::string pub_key_bytes_uncompressed(reinterpret_cast<char*>(pub_uncompressed), len_uncompressed);
    OPENSSL_free(pub_uncompressed);

    // Compressed public key
    EC_KEY_set_conv_form(key, POINT_CONVERSION_COMPRESSED);
    unsigned char *pub_compressed = NULL;
    int len_compressed = i2o_ECPublicKey(key, &pub_compressed);
    std::string pub_key_bytes_compressed(reinterpret_cast<char*>(pub_compressed), len_compressed);
    OPENSSL_free(pub_compressed);

    // Generate uncompressed address
    std::string pub_sha_uncompressed = sha256(pub_key_bytes_uncompressed);
    std::string pub_ripe_uncompressed = ripemd160(pub_sha_uncompressed);
    std::string address_bytes_uncompressed = std::string("\x00", 1) + pub_ripe_uncompressed;
    std::string checksum_uncompressed = sha256(sha256(address_bytes_uncompressed)).substr(0, 4);
    std::vector<unsigned char> full_uncompressed(address_bytes_uncompressed.begin(), address_bytes_uncompressed.end());
    full_uncompressed.insert(full_uncompressed.end(), checksum_uncompressed.begin(), checksum_uncompressed.end());
    addresses.uncompressed = EncodeBase58(full_uncompressed);

    // Generate compressed address
    std::string pub_sha_compressed = sha256(pub_key_bytes_compressed);
    std::string pub_ripe_compressed = ripemd160(pub_sha_compressed);
    std::string address_bytes_compressed = std::string("\x00", 1) + pub_ripe_compressed;
    std::string checksum_compressed = sha256(sha256(address_bytes_compressed)).substr(0, 4);
    std::vector<unsigned char> full_compressed(address_bytes_compressed.begin(), address_bytes_compressed.end());
    full_compressed.insert(full_compressed.end(), checksum_compressed.begin(), checksum_compressed.end());
    addresses.compressed = EncodeBase58(full_compressed);

    // Clean up
    EC_POINT_free(pub_key);
    BN_free(priv);
    EC_KEY_free(key);

    return addresses;
}

//-------------------------------------------------------------------------------

void save_found(const std::string& wif, const AddressPair& addresses) {
    std::ofstream f(found_file, std::ios::app);
    f << "WIF: " << wif << "\n";
    f << "  Uncompressed Address: " << addresses.uncompressed << "\n";
    f << "  Compressed Address: " << addresses.compressed << "\n\n";
}

//-------------------------------------------------------------------------------

void save_progress(const std::string& wif) {
    std::ofstream f(progress_file);
    f << wif;
}

std::string load_progress() {
    std::ifstream f(progress_file);
    std::string val;
    if (f >> val) return val;
    return "";
}

//-----------------------------------------------

void generate_wif_combinations(const std::string& template_wif, const std::string& resume_from = "") {
    std::vector<int> missing_indexes;
    for (size_t i = 0; i < template_wif.size(); ++i)
        if (template_wif[i] == '?') missing_indexes.push_back(i);

    size_t total = pow(BASE58_ALPHABET.size(), missing_indexes.size());
    std::cout << "Total combinations: " << total << "\n";

    std::string current = template_wif;
    std::string last_resume = resume_from;
    size_t attempts = 0;
    time_t start = std::time(nullptr);

    for (size_t n = 0; n < total; ++n) {
        std::string attempt = template_wif;
        size_t x = n;
        for (int i : missing_indexes) {
            attempt[i] = BASE58_ALPHABET[x % BASE58_ALPHABET.size()];
            x /= BASE58_ALPHABET.size();
        }

        if (!last_resume.empty() && attempt <= last_resume)
            continue;

        if (attempt < range_start || attempt > range_end)
            continue;

        std::string priv;
        if (wif_to_private_key(attempt, priv)) {
            AddressPair addresses = private_key_to_addresses(priv);
            std::cout << "[✓] Valid WIF found: " << attempt << "\n";
            std::cout << "  Uncompressed: " << addresses.uncompressed << "\n";
            std::cout << "  Compressed: " << addresses.compressed << "\n";
            save_found(attempt, addresses);
        }

        if (++attempts % 500 == 0) {
            double rate = attempts / double(std::time(nullptr) - start);
            std::cout << "[" << attempts << "] Trying: " << attempt << " | Rate: " << rate << " keys/sec ❌\n";
            save_progress(attempt);
        }
    }
}

int main() {
    std::string resume = load_progress();
    std::cout << "🔍 Starting brute force for partial: " << target_partial_wif << "\n";
    generate_wif_combinations(target_partial_wif, resume);
    return 0;
}
