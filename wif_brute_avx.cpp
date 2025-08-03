#include <iostream>
#include <fstream>
#include <vector>
#include <string>
#include <ctime>
#include <cmath>
#include <thread>
#include <mutex>
#include <atomic>
#include <openssl/ripemd.h>
#include <openssl/ec.h>
#include <openssl/obj_mac.h>
#include <openssl/sha.h>
#include "base58.h" 

// Configuration
const std::string BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const std::string target_partial_wif = "KwD???????xe5bCRZhiS5sEGMpmcRZdpAhmWLRfMmutGmPHtjVob";
const std::string range_start =        "KW1111111111";
const std::string range_end =          "Kzzzzzzzzzzz";
const std::string progress_file = "progress5.txt";
const std::string found_file = "found5.txt";
const int NUM_THREADS = std::thread::hardware_concurrency(); // Use all available cores

// Thread coordination
std::mutex mtx;
std::atomic<uint64_t> global_counter(0);
std::atomic<bool> found(false);

//-----------------------------------------------------------------------------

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

//-----------------------------------------------------------------------------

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
    std::vector<unsigned char> hash1(SHA256_DIGEST_LENGTH);
    std::vector<unsigned char> hash2(SHA256_DIGEST_LENGTH);
    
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

//-----------------------------------------------------------------------------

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

//-----------------------------------------------------------------------------

void save_found(const std::string& wif, const AddressPair& addresses) {
    std::lock_guard<std::mutex> lock(mtx);
    std::ofstream f(found_file, std::ios::app);
    if (!f.is_open()) {
        std::cerr << "Error opening found file for writing!\n";
        return;
    }
    f << "WIF: " << wif << "\n";
    f << "  Uncompressed Address: " << addresses.uncompressed << "\n";
    f << "  Compressed Address: " << addresses.compressed << "\n\n";
    f.flush();
    f.close(); // Explicitly close to ensure writing
    
    // Also print to console
    std::cout << "\n[FOUND AND SAVED]\n";
    std::cout << "WIF: " << wif << "\n";
    std::cout << "  Uncompressed: " << addresses.uncompressed << "\n";
    std::cout << "  Compressed: " << addresses.compressed << "\n\n";
}
//------------------------------------------------------------------------

// Update the save_progress function
void save_progress(const std::string& current_wif, uint64_t current_count) {
    std::lock_guard<std::mutex> lock(mtx);
    std::ofstream f(progress_file);
    if (f) {
        f << current_count << "\n" << current_wif;
        f.flush();
    }
}

// Update the load_progress function
std::pair<std::string, uint64_t> load_progress() {
    std::ifstream f(progress_file);
    std::string wif;
    uint64_t count = 0;
    
    if (f) {
        f >> count;
        f.ignore(); // Skip newline
        std::getline(f, wif);
    }
    
    return {wif, count};
}

//-----------------------------------------------------------------------------

void worker_thread(const std::string& template_wif,
                 const std::vector<int>& missing_indexes,
                 uint64_t start, uint64_t end,
                 uint64_t initial_global_count) {
    try {
        std::string attempt = template_wif;
        std::string priv;
        uint64_t local_counter = 0;
        const uint64_t report_interval = 10000;
        time_t last_report = time(nullptr);
        bool should_save = false;

        for (uint64_t n = start; n < end && !found; n++) {
            // Generate attempt
            uint64_t x = n;
            for (int i : missing_indexes) {
                attempt[i] = BASE58_ALPHABET[x % BASE58_ALPHABET.size()];
                x /= BASE58_ALPHABET.size();
            }

            // Skip if out of range
            if (attempt < range_start || attempt > range_end) {
                global_counter++;
                continue;
            }

            // Process WIF
            if (wif_to_private_key(attempt, priv)) {
                auto addresses = private_key_to_addresses(priv);
                {
                std::lock_guard<std::mutex> lock(mtx);
                std::cout << "\n[FOUND] " << attempt << "\n";
                std::cout << "  Uncompressed: " << addresses.uncompressed << "\n";
                std::cout << "  Compressed: " << addresses.compressed << "\n";
            }
                save_found(attempt, addresses);
            }

            // Progress reporting
            if (++local_counter % report_interval == 0) {
                global_counter += report_interval;
                time_t now = time(nullptr);
                if (now != last_report) {
                    double rate = report_interval / (now - last_report);
                    {
                        std::lock_guard<std::mutex> lock(mtx);
                        std::cout << "[Progress] " << global_counter + initial_global_count
                                  << " (" << rate << " keys/sec) Current: "
                                  << attempt << "\n";
                    }
                    save_progress(attempt, global_counter + initial_global_count);
                    last_report = now;
                }
            }
        }
    } catch (const std::exception& e) {
        std::cerr << "Thread error: " << e.what() << "\n";
    }
}

//-----------------------------------------------------------------------------

void generate_wif_combinations(const std::string& template_wif) {
    // Find missing character positions
    std::vector<int> missing_indexes;
    for (size_t i = 0; i < template_wif.size(); ++i) {
        if (template_wif[i] == '?') missing_indexes.push_back(i);
    }

    // Calculate total combinations
    uint64_t total = static_cast<uint64_t>(pow(BASE58_ALPHABET.size(), missing_indexes.size()));
    std::cout << "Total combinations: " << total << "\n";
    std::cout << "Using " << NUM_THREADS << " threads\n";

    // Load progress
    auto [resume_wif, resume_count] = load_progress();
    if (!resume_wif.empty()) {
        std::cout << "Resuming from attempt " << resume_count 
                  << " (" << resume_wif << ")\n";
    }

    // Prepare threads
    std::vector<std::thread> threads;
    uint64_t chunk_size = total / NUM_THREADS;
    
    // Create worker threads
    for (int i = 0; i < NUM_THREADS; i++) {
        uint64_t start = i * chunk_size;
        uint64_t end = (i == NUM_THREADS - 1) ? total : start + chunk_size;
        threads.emplace_back(worker_thread, template_wif, missing_indexes, 
                           start, end, resume_count);
    }

    while (!found && global_counter < total) {
    std::this_thread::sleep_for(std::chrono::seconds(1));
    uint64_t current = global_counter;
    double progress = (double)current / total * 100.0;
    std::cout << "Progress: " << progress << "% (" << current << "/" << total << ")\n";
    }


    // Wait for threads to finish
    for (auto& t : threads) {
        t.join();
    }

    if (found) {
    std::cout << "\n[SEARCH COMPLETED] Valid WIF found and saved.\n";
    } else {
    std::cout << "\n[SEARCH COMPLETED] Reached end of range without finding valid WIF.\n";
    }

}

//-----------------------------------------------------------------------------

int main() {
    std::cout << "🔍 Starting brute force for: " << target_partial_wif << "\n";
    generate_wif_combinations(target_partial_wif);
    return 0;
}