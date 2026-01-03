#include "CAST256.h"

uint32_t ROL32(const uint32_t& l, const uint32_t& r)
{
    return (((l) << (r)) | ((l) >> (32 - (r))));
}

void F1(uint32_t& y, uint32_t& x, const uint8_t& kr, const uint32_t& km)
{
    uint32_t t;
    t = km + x;//static_cast<uint32_t>(x) + km;
    t = ROL32(t, kr);
    y ^= ((S1(t, 3) ^ S2(t, 2)) - S3(t, 1)) + S4(t, 0);
}

void F2(uint32_t& y, uint32_t& x, const uint8_t kr, const uint32_t km)
{
    uint32_t t;
    t = km ^ x;
    t = ROL32(t, kr);
    y ^= ((S1(t, 3) - S2(t, 2)) + S3(t, 1)) ^ S4(t, 0);
}

void F3(uint32_t& y, uint32_t& x, const uint8_t kr, const uint32_t km)
{
    uint32_t t;
    t = km - x;
    t = ROL32(t, kr);
    y ^= ((S1(t, 3) + S2(t, 2)) ^ S3(t, 1)) - S4(t, 0);
}

void Q(uint32_t& a, uint32_t& b, uint32_t& c, uint32_t& d, const uint8_t* kr, const uint32_t* km)
{
    F1(c, d, kr[0], km[0]);
    F2(b, c, kr[1], km[1]);
    F3(a, b, kr[2], km[2]);
    F1(d, a, kr[3], km[3]);
}

void QBAR(uint32_t& a, uint32_t& b, uint32_t& c, uint32_t& d, const uint8_t* kr, const uint32_t* km)
{
    F1(d, a, kr[3], km[3]);
    F3(a, b, kr[2], km[2]);
    F2(b, c, kr[1], km[1]);
    F1(c, d, kr[0], km[0]);
}

void W(uint32_t& a, uint32_t& b, uint32_t& c, uint32_t& d,
    uint32_t& e, uint32_t& f, uint32_t& g, uint32_t& h, const uint8_t* tr, const uint32_t* tm)
{
    F1(g, h, tr[0], tm[0]);
    F2(f, g, tr[1], tm[1]);
    F3(e, f, tr[2], tm[2]);
    F1(d, e, tr[3], tm[3]);
    F2(c, d, tr[4], tm[4]);
    F3(b, c, tr[5], tm[5]);
    F1(a, b, tr[6], tm[6]);
    F2(h, a, tr[7], tm[7]);
}

uint32_t Load32Bytes(std::basic_string<uint8_t>::iterator iter_begin,
    std::basic_string<uint8_t>::iterator iter_end)
{
    uint32_t result = 0;

    for (int i = 3; i >= 0 && iter_begin != iter_end; --i)
    {
        result |= (*iter_begin++) << (8 * i);
    }

    return result;
}

void Store32Bytes(uint32_t word, std::basic_string<uint8_t>::iterator iter_begin,
    std::basic_string<uint8_t>::iterator iter_end)
{
    for (int i = 3; i >= 0 && iter_begin != iter_end; --i)
    {
        (*iter_begin++) = word >> (8 * i);
    }
}

void cast256Init(Cast256Context* context, std::basic_string<uint8_t> key)
{
    uint32_t a, b, c, d, e, f, g, h;

    //Check parameters
    if (context == NULL || key.empty())
    {
        throw std::exception("INVALID_PARAMETER");
    }

    //CAST-256 has a variable key size (128, 160, 192, 224, or 256 bits)
    if (key.size() < 16 || key.size() > 32 || (key.size() % 4) != 0)
    {
        throw std::exception("INVALID_KEY. MUST BE 16, 20, 24, 28, 32 bits");
    }

    //Let ABCDEFGH be the primary key K
    a = Load32Bytes(key.begin(), key.end());
    b = Load32Bytes(key.begin() + 4, key.end());
    c = Load32Bytes(key.begin() + 8, key.end());
    d = Load32Bytes(key.begin() + 12, key.end());

    //For key sizes less than 256 bits, the key is padded with zero bytes
    e = (key.size() >= 20) ? Load32Bytes(key.begin() + 16, key.end()) : 0;
    f = (key.size() >= 24) ? Load32Bytes(key.begin() + 20, key.end()) : 0;
    g = (key.size() >= 28) ? Load32Bytes(key.begin() + 24, key.end()) : 0;
    h = (key.size() >= 32) ? Load32Bytes(key.begin() + 28, key.end()) : 0;

    //Key schedule
    for (size_t i = 0; i < 12; i++)
    {
        W(a, b, c, d, e, f, g, h, tr[(2 * i) % 4], tm[2 * i]);
        W(a, b, c, d, e, f, g, h, tr[(2 * i + 1) % 4], tm[2 * i + 1]);

        //Save rotate subkeys Kr (only the 5 least significant bits are used)
        context->kr[i][0] = a & 0x1F;
        context->kr[i][1] = c & 0x1F;
        context->kr[i][2] = e & 0x1F;
        context->kr[i][3] = g & 0x1F;

        //Save masking subkeys Km
        context->km[i][0] = h;
        context->km[i][1] = f;
        context->km[i][2] = d;
        context->km[i][3] = b;
    }
}

std::basic_string<uint8_t> IVGenerator()
{
    std::basic_string<uint8_t> iv;
    iv.resize(ENC_DEC_BLOCK_SIZE, 0);

    for (auto& el : iv)
    {
        el = rand() % 26 + 97;//English
    }

    return iv;
}

void BlockAligment(std::basic_string<uint8_t>& block)
{
    if (block.size() % ENC_DEC_BLOCK_SIZE != 0)
    {
        block.resize(block.size() + (ENC_DEC_BLOCK_SIZE - block.size() % ENC_DEC_BLOCK_SIZE), ' ');
    }
}

std::basic_string<uint8_t> cast256EncryptBlock(Cast256Context* context, std::basic_string<uint8_t> input)
{
    if (input.size() != 16)
    {
        throw std::exception("INVALID INPUT BLOCK SIZE");
    }

    std::basic_string<uint8_t> output;
    output.resize(16);

    uint32_t a;
    uint32_t b;
    uint32_t c;
    uint32_t d;

    //The 16 bytes of plaintext are split into 4 words
    a = Load32Bytes(input.begin(), input.end());
    b = Load32Bytes(input.begin() + 4, input.end());
    c = Load32Bytes(input.begin() + 8, input.end());
    d = Load32Bytes(input.begin() + 12, input.end());

    //48 rounds in 12 quad-rounds
    Q(a, b, c, d, context->kr[0], context->km[0]);
    Q(a, b, c, d, context->kr[1], context->km[1]);
    Q(a, b, c, d, context->kr[2], context->km[2]);
    Q(a, b, c, d, context->kr[3], context->km[3]);
    Q(a, b, c, d, context->kr[4], context->km[4]);
    Q(a, b, c, d, context->kr[5], context->km[5]);

    QBAR(a, b, c, d, context->kr[6], context->km[6]);
    QBAR(a, b, c, d, context->kr[7], context->km[7]);
    QBAR(a, b, c, d, context->kr[8], context->km[8]);
    QBAR(a, b, c, d, context->kr[9], context->km[9]);
    QBAR(a, b, c, d, context->kr[10], context->km[10]);
    QBAR(a, b, c, d, context->kr[11], context->km[11]);

    //The 4 words of ciphertext are then written as 16 bytes
    Store32Bytes(a, output.begin(), output.end());
    Store32Bytes(b, output.begin() + 4, output.end());
    Store32Bytes(c, output.begin() + 8, output.end());
    Store32Bytes(d, output.begin() + 12, output.end());

    return output;
}

std::basic_string<uint8_t> cast256DecryptBlock(Cast256Context* context, std::basic_string<uint8_t> input)
{
    std::basic_string<uint8_t> output;
    output.resize(16);

    uint32_t a;
    uint32_t b;
    uint32_t c;
    uint32_t d;

    //The 16 bytes of ciphertext are split into 4 words
    a = Load32Bytes(input.begin(), input.end());
    b = Load32Bytes(input.begin() + 4, input.end());
    c = Load32Bytes(input.begin() + 8, input.end());
    d = Load32Bytes(input.begin() + 12, input.end());

    //Decryption is identical to encryption except that the sets of quad-round
    //keys Kr and Km derived from K are used in reverse order
    Q(a, b, c, d, context->kr[11], context->km[11]);
    Q(a, b, c, d, context->kr[10], context->km[10]);
    Q(a, b, c, d, context->kr[9], context->km[9]);
    Q(a, b, c, d, context->kr[8], context->km[8]);
    Q(a, b, c, d, context->kr[7], context->km[7]);
    Q(a, b, c, d, context->kr[6], context->km[6]);

    QBAR(a, b, c, d, context->kr[5], context->km[5]);
    QBAR(a, b, c, d, context->kr[4], context->km[4]);
    QBAR(a, b, c, d, context->kr[3], context->km[3]);
    QBAR(a, b, c, d, context->kr[2], context->km[2]);
    QBAR(a, b, c, d, context->kr[1], context->km[1]);
    QBAR(a, b, c, d, context->kr[0], context->km[0]);

    //The 4 words of plaintext are then written as 16 bytes
    Store32Bytes(a, output.begin(), output.end());
    Store32Bytes(b, output.begin() + 4, output.end());
    Store32Bytes(c, output.begin() + 8, output.end());
    Store32Bytes(d, output.begin() + 12, output.end());

    return output;
}

std::basic_string<uint8_t> ecb_encrypt(Cast256Context* context, std::basic_string<uint8_t> plaintext)
{
    BlockAligment(plaintext);
    std::basic_string<uint8_t> ciphertext;
    ciphertext.reserve(plaintext.size());

    for (size_t i = 0; i < plaintext.size(); i += ENC_DEC_BLOCK_SIZE)
    {
        ciphertext += cast256EncryptBlock(context, plaintext.substr(i, ENC_DEC_BLOCK_SIZE));
    }

    return ciphertext;
}

std::basic_string<uint8_t> ecb_decrypt(Cast256Context* context, std::basic_string<uint8_t> ciphertext)
{
    BlockAligment(ciphertext);
    std::basic_string<uint8_t> plaintext;
    plaintext.reserve(ciphertext.size());

    for (int i = 0; i < ciphertext.size(); i += ENC_DEC_BLOCK_SIZE)
    {
        plaintext += cast256DecryptBlock(context, ciphertext.substr(i, ENC_DEC_BLOCK_SIZE));
    }

    return plaintext;
}

std::basic_string<uint8_t> cbc_encrypt(Cast256Context* context, std::basic_string<uint8_t> plaintext, uint8_t* iv)
{
    BlockAligment(plaintext);

    std::basic_string<uint8_t> ciphertext = plaintext;

    std::basic_string<uint8_t> str_key;
    str_key.resize(16);

    std::array<uint8_t, ENC_DEC_BLOCK_SIZE> prev_block;
    std::copy(iv, iv + ENC_DEC_BLOCK_SIZE, prev_block.begin());

    for (size_t i = 0; i < ciphertext.size(); i += ENC_DEC_BLOCK_SIZE)
    {
        for (size_t j = 0; j < ENC_DEC_BLOCK_SIZE && i + j < ciphertext.size(); ++j)
        {
            ciphertext[i + j] ^= prev_block[j];
        }

        str_key = cast256EncryptBlock(context, ciphertext.substr(i, ENC_DEC_BLOCK_SIZE));

        std::memcpy(ciphertext.data() + i, str_key.data(), ENC_DEC_BLOCK_SIZE);

        std::copy(ciphertext.data() + i, ciphertext.data() + i + ENC_DEC_BLOCK_SIZE, prev_block.begin());
    }

    return ciphertext;
}

std::basic_string<uint8_t> cbc_decrypt(Cast256Context* context, std::basic_string<uint8_t> ciphertext, uint8_t* iv)
{
    BlockAligment(ciphertext);

    std::basic_string<uint8_t> plaintext;
    plaintext.resize(ciphertext.size());

    std::basic_string<uint8_t> str_key;
    str_key.resize(16);

    uint8_t prev_ciphertext[ENC_DEC_BLOCK_SIZE];
    std::copy(iv, iv + ENC_DEC_BLOCK_SIZE, prev_ciphertext);

    for (size_t i = 0; i < ciphertext.size(); i += ENC_DEC_BLOCK_SIZE)
    {
        std::basic_string<uint8_t> current_block(ciphertext.begin() + i, ciphertext.begin() + i + ENC_DEC_BLOCK_SIZE);

        std::basic_string<uint8_t> decrypted = cast256DecryptBlock(context, current_block);

        for (size_t j = 0; j < ENC_DEC_BLOCK_SIZE; ++j)
        {
            plaintext[i + j] = decrypted[j] ^ prev_ciphertext[j];
        }

        std::copy(ciphertext.data() + i, ciphertext.data() + i + ENC_DEC_BLOCK_SIZE, prev_ciphertext);
    }

    return plaintext;
}