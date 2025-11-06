// ============== CHACHA20 WITH USER INPUT - MCA 101 READY =============
// Compile: g++ -std=c++17 chacha20_user.cpp -o chacha20_user
// Run: ./chacha20_user
// ===================================================================

// Include standard input/output library
#include <iostream>

// Include library for formatting output (used for hex printing)
#include <iomanip>

// Include vector for dynamic array handling
#include <vector>

// Include array for fixed-size arrays (for key and nonce)
#include <array>

// Include string library to handle text input/output
#include <string>

// Include cstring for basic C-style memory operations
#include <cstring>

// Include cstdint for fixed-width integer types (uint8_t, uint32_t)
#include <cstdint>

// Define shorter type aliases for clarity
using u8 = uint8_t;   // u8 is an 8-bit unsigned integer
using u32 = uint32_t; // u32 is a 32-bit unsigned integer

// Define a macro for 32-bit left rotation (circular shift left)
#define ROTL32(v, n) ((v << n) | (v >> (32 - n)))

// Define the ChaCha20 "Quarter Round" (QR) macro
// This mixes four 32-bit words a, b, c, d
#define QR(a, b, c, d) \
    a += b;            /* add b to a */ \
    d ^= a;            /* XOR d with a */ \
    d = ROTL32(d, 16); /* rotate d left by 16 bits */ \
    c += d;            /* add d to c */ \
    b ^= c;            /* XOR b with c */ \
    b = ROTL32(b, 12); /* rotate b left by 12 bits */ \
    a += b;            /* add b to a again */ \
    d ^= a;            /* XOR d with a again */ \
    d = ROTL32(d, 8);  /* rotate d left by 8 bits */ \
    c += d;            /* add d to c again */ \
    b ^= c;            /* XOR b with c again */ \
    b = ROTL32(b, 7);  /* rotate b left by 7 bits */

// ============================
//   ChaCha20 CLASS DEFINITION
// ============================
class ChaCha20
{
private: // Private section: internal data and helper methods

    // The ChaCha20 state is made of 16 unsigned 32-bit words (512 bits total)
    std::array<u32, 16> state{};

    // Initialize the ChaCha20 state with key, nonce, and counter
    void initialize(const std::array<u8, 32> &key,   // 32-byte key
                    const std::array<u8, 12> &nonce, // 12-byte nonce
                    u32 counter = 1)                 // 4-byte counter (default 1)
    {
        // Set the first four words to constant ASCII text "expand 32-byte k"
        state[0] = 0x61707865; // "expa"
        state[1] = 0x3320646e; // "nd 3"
        state[2] = 0x79622d32; // "2-by"
        state[3] = 0x6b206574; // "te k"

        // Load the 256-bit key into state[4]..state[11]
        for (int i = 0; i < 8; ++i) // Loop 8 times (8 * 4 bytes = 32 bytes)
        {
            // Convert 4 bytes from key into one 32-bit word (little-endian order)
            state[4 + i] = key[4 * i] |
                           (key[4 * i + 1] << 8) |
                           (key[4 * i + 2] << 16) |
                           (key[4 * i + 3] << 24);
        }

        // Set block counter in state[12]
        state[12] = counter;

        // Set the 96-bit (12-byte) nonce into state[13], state[14], state[15]
        state[13] = nonce[0] | (nonce[1] << 8) | (nonce[2] << 16) | (nonce[3] << 24);
        state[14] = nonce[4] | (nonce[5] << 8) | (nonce[6] << 16) | (nonce[7] << 24);
        state[15] = nonce[8] | (nonce[9] << 8) | (nonce[10] << 16) | (nonce[11] << 24);
    }

    // Generate a keystream of given length in bytes
    std::vector<u8> generate_keystream(size_t len)
    {
        // Create a vector to store keystream bytes
        std::vector<u8> keystream;

        // Reserve memory to avoid repeated reallocation
        keystream.reserve(len);

        // Copy initial state to a working state
        auto working = state;

        // Each ChaCha20 block produces 64 bytes (512 bits)
        std::array<u8, 64> block{};

        // Continue until the requested keystream length is produced
        while (keystream.size() < len)
        {
            // Copy working state into a temporary array x for transformation
            auto x = working;

            // Perform 20 rounds (10 column + 10 diagonal rounds)
            for (int i = 0; i < 10; ++i)
            {
                // Column rounds (mix columns)
                QR(x[0], x[4], x[8], x[12]);
                QR(x[1], x[5], x[9], x[13]);
                QR(x[2], x[6], x[10], x[14]);
                QR(x[3], x[7], x[11], x[15]);

                // Diagonal rounds (mix diagonals)
                QR(x[0], x[5], x[10], x[15]);
                QR(x[1], x[6], x[11], x[12]);
                QR(x[2], x[7], x[8], x[13]);
                QR(x[3], x[4], x[9], x[14]);
            }

            // After 20 rounds, add original state to transformed state (mod 2^32)
            for (int i = 0; i < 16; ++i)
                x[i] += working[i];

            // Convert 32-bit words into bytes (little-endian order)
            for (int i = 0; i < 16; ++i)
            {
                u32 v = x[i];                  // Get 32-bit value
                block[4 * i] = v & 0xff;       // Lowest byte
                block[4 * i + 1] = (v >> 8) & 0xff;  // Next byte
                block[4 * i + 2] = (v >> 16) & 0xff; // Next byte
                block[4 * i + 3] = (v >> 24) & 0xff; // Highest byte
            }

            // Determine how many bytes are still needed
            size_t needed = len - keystream.size();

            // Copy either full 64-byte block or remaining needed bytes
            size_t copy = (needed < 64) ? needed : 64;

            // Insert generated bytes into keystream vector
            keystream.insert(keystream.end(), block.begin(), block.begin() + copy);

            // Increment block counter (important for next block)
            working[12]++;
        }

        // Return the generated keystream bytes
        return keystream;
    }

public: // Public section: user-facing methods

    // Encrypt function: XOR plaintext with generated keystream
    std::vector<u8> encrypt(const std::string &plaintext,
                            const std::array<u8, 32> &key,
                            const std::array<u8, 12> &nonce,
                            u32 counter = 1)
    {
        // Initialize internal state
        initialize(key, nonce, counter);

        // Generate keystream of same length as plaintext
        auto ks = generate_keystream(plaintext.size());

        // Prepare output vector for ciphertext
        std::vector<u8> cipher(plaintext.size());

        // XOR each plaintext byte with corresponding keystream byte
        for (size_t i = 0; i < plaintext.size(); ++i)
            cipher[i] = static_cast<u8>(plaintext[i]) ^ ks[i];

        // Return ciphertext bytes
        return cipher;
    }

    // Decrypt function: identical to encrypt (XOR again)
    std::string decrypt(const std::vector<u8> &ciphertext,
                        const std::array<u8, 32> &key,
                        const std::array<u8, 12> &nonce,
                        u32 counter = 1)
    {
        // Reinitialize the same state
        initialize(key, nonce, counter);

        // Generate the same keystream
        auto ks = generate_keystream(ciphertext.size());

        // Create output string for plaintext
        std::string plain(ciphertext.size(), 0);

        // XOR ciphertext with keystream to recover plaintext
        for (size_t i = 0; i < ciphertext.size(); ++i)
            plain[i] = ciphertext[i] ^ ks[i];

        // Return the decrypted string
        return plain;
    }
};

// ===========================
// Helper function to print data in hexadecimal format
// ===========================
void print_hex(const std::string &label, const std::vector<u8> &data)
{
    // Print the label and data size
    std::cout << label << " (" << data.size() << " bytes):\n    ";

    // Loop through every byte in the vector
    for (size_t i = 0; i < data.size(); ++i)
    {
        // Print each byte as two-digit hex (00 to ff)
        std::cout << std::hex << std::setw(2) << std::setfill('0') << (int)data[i] << ' ';

        // After every 16 bytes, print a newline for readability
        if ((i + 1) % 16 == 0)
            std::cout << "\n    ";
    }

    // Return output format to normal decimal
    std::cout << std::dec << "\n\n";
}

// ===========================
//           MAIN FUNCTION
// ===========================
int main()
{
    // Display header
    std::cout << "================================================\n";
    std::cout << "     CHACHA20 ENCRYPTION - USER INPUT MODE     \n";
    std::cout << "================================================\n\n";

    // Define a fixed 32-byte (256-bit) key
    std::array<u8, 32> key = {
        0, 1, 2, 3, 4, 5, 6, 7,
        8, 9, 10, 11, 12, 13, 14, 15,
        16, 17, 18, 19, 20, 21, 22, 23,
        24, 25, 26, 27, 28, 29, 30, 31};

    // Define a fixed 12-byte (96-bit) nonce
    std::array<u8, 12> nonce = {0, 0, 0, 9, 0, 0, 0, 0x4a, 0, 0, 0, 0};

    // Declare string to hold plaintext message
    std::string plaintext;

    // Ask user for input message
    std::cout << "Enter your secret message: ";

    // Read one full line of input (including spaces)
    std::getline(std::cin, plaintext);

    // If user enters nothing, use a default message
    if (plaintext.empty())
    {
        std::cout << "No input! Using default message.\n";
        plaintext = "Hello MCA-101 Students! This is ChaCha20 encryption live!";
    }

    // Create ChaCha20 object
    ChaCha20 chacha;

    // Encrypt plaintext using ChaCha20
    auto ciphertext = chacha.encrypt(plaintext, key, nonce, 1);

    // Decrypt ciphertext back into plaintext
    std::string decrypted = chacha.decrypt(ciphertext, key, nonce, 1);

    // Print separator line
    std::cout << "\n" << std::string(50, '=') << "\n";

    // Display original message
    std::cout << "Original Message:\n    " << plaintext << "\n\n";

    // Print ciphertext in hexadecimal format
    print_hex("Encrypted (Ciphertext)", ciphertext);

    // Print decrypted message
    std::cout << "Decrypted Message:\n    " << decrypted << "\n\n";

    // Verify encryption correctness by comparing plaintext and decrypted text
    if (plaintext == decrypted)
        std::cout << "VERIFICATION SUCCESS! Encryption works perfectly!\n";
    else
        std::cout << "ERROR! Something went wrong.\n";

    // Return 0 means program executed successfully
    return 0;
}
