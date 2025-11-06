// ============== CHACHA20 WITH USER INPUT - MCA 101 READY =============
// Compile: g++ -std=c++17 chacha20_user.cpp -o chacha20_user
// Run: ./chacha20_user
// ===================================================================

#include <iostream>
#include <iomanip>
#include <vector>
#include <array>
#include <string>
#include <cstring>
#include <cstdint>

using u8 = uint8_t;
using u32 = uint32_t;

#define ROTL32(v, n) ((v << n) | (v >> (32 - n)))

#define QR(a, b, c, d) \
    a += b;            \
    d ^= a;            \
    d = ROTL32(d, 16); \
    c += d;            \
    b ^= c;            \
    b = ROTL32(b, 12); \
    a += b;            \
    d ^= a;            \
    d = ROTL32(d, 8);  \
    c += d;            \
    b ^= c;            \
    b = ROTL32(b, 7);

class ChaCha20
{
private:
    std::array<u32, 16> state{};

    void initialize(const std::array<u8, 32> &key,
                    const std::array<u8, 12> &nonce,
                    u32 counter = 1)
    {
        state[0] = 0x61707865;
        state[1] = 0x3320646e;
        state[2] = 0x79622d32;
        state[3] = 0x6b206574;

        for (int i = 0; i < 8; ++i)
        {
            state[4 + i] = key[4 * i] |
                           (key[4 * i + 1] << 8) |
                           (key[4 * i + 2] << 16) |
                           (key[4 * i + 3] << 24);
        }

        state[12] = counter;
        state[13] = nonce[0] | (nonce[1] << 8) | (nonce[2] << 16) | (nonce[3] << 24);
        state[14] = nonce[4] | (nonce[5] << 8) | (nonce[6] << 16) | (nonce[7] << 24);
        state[15] = nonce[8] | (nonce[9] << 8) | (nonce[10] << 16) | (nonce[11] << 24);
    }

    std::vector<u8> generate_keystream(size_t len)
    {
        std::vector<u8> keystream;
        keystream.reserve(len);
        auto working = state;
        std::array<u8, 64> block{};

        while (keystream.size() < len)
        {
            auto x = working;

            for (int i = 0; i < 10; ++i)
            {
                QR(x[0], x[4], x[8], x[12]);
                QR(x[1], x[5], x[9], x[13]);
                QR(x[2], x[6], x[10], x[14]);
                QR(x[3], x[7], x[11], x[15]);
                QR(x[0], x[5], x[10], x[15]);
                QR(x[1], x[6], x[11], x[12]);
                QR(x[2], x[7], x[8], x[13]);
                QR(x[3], x[4], x[9], x[14]);
            }

            for (int i = 0; i < 16; ++i)
                x[i] += working[i];

            for (int i = 0; i < 16; ++i)
            {
                u32 v = x[i];
                block[4 * i] = v & 0xff;
                block[4 * i + 1] = (v >> 8) & 0xff;
                block[4 * i + 2] = (v >> 16) & 0xff;
                block[4 * i + 3] = (v >> 24) & 0xff;
            }

            size_t needed = len - keystream.size();
            size_t copy = (needed < 64) ? needed : 64;
            keystream.insert(keystream.end(), block.begin(), block.begin() + copy);

            working[12]++;
        }
        return keystream;
    }

public:
    std::vector<u8> encrypt(const std::string &plaintext,
                            const std::array<u8, 32> &key,
                            const std::array<u8, 12> &nonce,
                            u32 counter = 1)
    {
        initialize(key, nonce, counter);
        auto ks = generate_keystream(plaintext.size());
        std::vector<u8> cipher(plaintext.size());

        for (size_t i = 0; i < plaintext.size(); ++i)
            cipher[i] = static_cast<u8>(plaintext[i]) ^ ks[i];

        return cipher;
    }

    std::string decrypt(const std::vector<u8> &ciphertext,
                        const std::array<u8, 32> &key,
                        const std::array<u8, 12> &nonce,
                        u32 counter = 1)
    {
        initialize(key, nonce, counter);
        auto ks = generate_keystream(ciphertext.size());
        std::string plain(ciphertext.size(), 0);

        for (size_t i = 0; i < ciphertext.size(); ++i)
            plain[i] = ciphertext[i] ^ ks[i];

        return plain;
    }
};

// Print hex nicely
void print_hex(const std::string &label, const std::vector<u8> &data)
{
    std::cout << label << " (" << data.size() << " bytes):\n    ";
    for (size_t i = 0; i < data.size(); ++i)
    {
        std::cout << std::hex << std::setw(2) << std::setfill('0') << (int)data[i] << ' ';
        if ((i + 1) % 16 == 0)
            std::cout << "\n    ";
    }
    std::cout << std::dec << "\n\n";
}

int main()
{
    std::cout << "================================================\n";
    std::cout << "     CHACHA20 ENCRYPTION - USER INPUT MODE     \n";
    std::cout << "================================================\n\n";

    // Fixed key & nonce (you can change if you want)
    std::array<u8, 32> key = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
                              16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31};

    std::array<u8, 12> nonce = {0, 0, 0, 9, 0, 0, 0, 0x4a, 0, 0, 0, 0};

    std::string plaintext;
    std::cout << "Enter your secret message: ";
    std::getline(std::cin, plaintext);

    if (plaintext.empty())
    {
        std::cout << "No input! Using default message.\n";
        plaintext = "Hello MCA-101 Students! This is ChaCha20 encryption live!";
    }

    ChaCha20 chacha;

    // Encrypt
    auto ciphertext = chacha.encrypt(plaintext, key, nonce, 1);

    // Decrypt
    std::string decrypted = chacha.decrypt(ciphertext, key, nonce, 1);

    // Show results
    std::cout << "\n"
              << std::string(50, '=') << "\n";
    std::cout << "Original Message:\n    " << plaintext << "\n\n";

    print_hex("Encrypted (Ciphertext)", ciphertext);

    std::cout << "Decrypted Message:\n    " << decrypted << "\n\n";

    if (plaintext == decrypted)
        std::cout << "VERIFICATION SUCCESS! Encryption works perfectly!\n";
    else
        std::cout << "ERROR! Something went wrong.\n";

      return 0;
}