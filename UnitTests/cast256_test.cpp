#include <gtest/gtest.h>
#include <CAST256.h>
#include <algorithm>
#include <cstring>

using bs_string = std::basic_string<uint8_t>;
using string = std::string;

namespace Cast256UnitTests
{
	TEST(cast256EncryptBlock, hello_madonna)
	{
		Cast256Context context;
		string key("ABCDABCDABCDABCD");
		bs_string bs_key(key.begin(), key.end());
		cast256Init(&context, bs_key);

		string input("Привет, Мадонна!");
		bs_string bs_input(input.begin(), input.end());

		bs_string crypto;
		crypto.resize(16);
		bs_string bs_output;
		bs_output.resize(16);

		crypto = cast256EncryptBlock(&context, bs_input);

		bs_output = cast256DecryptBlock(&context, crypto);

		//EXPECT
		EXPECT_EQ(strcmp(input.c_str(), reinterpret_cast<const char*>(bs_output.c_str())), 0);
	}

	TEST(cast256EncryptBlock, bad_weather)
	{
		Cast256Context context;
		string key("1234567890123456");
		bs_string bs_key(key.begin(), key.end());
		cast256Init(&context, bs_key);

		string input("Шел дождь и снег");
		bs_string bs_input(input.begin(), input.end());

		bs_string crypto;
		crypto.resize(16);
		bs_string bs_output;
		bs_output.resize(16);

		crypto = cast256EncryptBlock(&context, bs_input);

		bs_output = cast256DecryptBlock(&context, crypto);

		//EXPECT
		EXPECT_EQ(strcmp(input.c_str(), reinterpret_cast<const char*>(bs_output.c_str())), 0);
	}

	TEST(cast256EncryptBlock, ascii_short_message)
	{
		Cast256Context context;
		string key("AAAAAAAAAAAAAAAA");
		bs_string bs_key(key.begin(), key.end());
		cast256Init(&context, bs_key);

		string input("Hellloo, woorld!");
		bs_string bs_input;
		bs_input.resize(16);
		std::fill(bs_input.begin(), bs_input.end(), 0);
		auto copy_len = std::min(input.size(), (size_t)16);
		std::copy(input.begin(), input.begin() + copy_len, bs_input.begin());

		bs_string crypto;
		crypto.resize(16);
		bs_string bs_output;
		bs_output.resize(16);

		crypto = cast256EncryptBlock(&context, bs_input);

		bs_output = cast256DecryptBlock(&context, crypto);

		// Compare full 16-byte blocks
		EXPECT_EQ(0, memcmp(bs_input.data(), bs_output.data(), 16));
	}

	TEST(cast256EncryptBlock, all_zero_block)
	{
		Cast256Context context;
		string key("0000000000000000");
		bs_string bs_key(key.begin(), key.end());
		cast256Init(&context, bs_key);

		bs_string bs_input;
		bs_input.resize(16);
		std::fill(bs_input.begin(), bs_input.end(), 0);

		bs_string crypto;
		crypto.resize(16);
		bs_string bs_output;
		bs_output.resize(16);

		crypto = cast256EncryptBlock(&context, bs_input);

		bs_output = cast256DecryptBlock(&context, crypto);

		EXPECT_EQ(0, memcmp(bs_input.data(), bs_output.data(), 16));
	}

	TEST(cast256EncryptBlock, exact_16_bytes)
	{
		Cast256Context context;
		string key("KeyFor16BytesBlk");
		bs_string bs_key(key.begin(), key.end());
		cast256Init(&context, bs_key);

		string input("1234567890ABCDEF"); // 16 chars
		bs_string bs_input(input.begin(), input.end());

		bs_string crypto;
		crypto.resize(16);
		bs_string bs_output;
		bs_output.resize(16);

		crypto = cast256EncryptBlock(&context, bs_input);

		bs_output = cast256DecryptBlock(&context, crypto);

		EXPECT_EQ(0, memcmp(bs_input.data(), bs_output.data(), 16));
	}

	TEST(ecb_encrypt, ecb_example)
	{
		Cast256Context context;
		string key("KeyFor16BytesBlk");
		bs_string bs_key(key.begin(), key.end());
		cast256Init(&context, bs_key);

		string input("1234567890ABCDEFGHasdasdwqeqsafsad"); // 34 chars
		bs_string bs_input(input.begin(), input.end());

		bs_string crypto;
		crypto.resize(16);
		bs_string bs_output;
		bs_output.resize(16);

		crypto = ecb_encrypt(&context, bs_input);

		bs_output = ecb_decrypt(&context, crypto);

		EXPECT_EQ(0, memcmp(bs_input.data(), bs_output.data(), bs_input.size()));
	}

	TEST(ecb_encrypt, giant_random_text)
	{
		Cast256Context context;
		string key("KeyFor16BytesBlk");
		bs_string bs_key(key.begin(), key.end());
		cast256Init(&context, bs_key);

		string input;
		input.resize(rand() % 256 + 256);

		for (auto& ch : input)
		{
			ch = static_cast<char>(rand() % 94 + 32);
		}

		bs_string bs_input(input.begin(), input.end());

		bs_string crypto;
		crypto.resize(16);
		bs_string bs_output;
		bs_output.resize(16);

		crypto = ecb_encrypt(&context, bs_input);

		bs_output = ecb_decrypt(&context, crypto);

		EXPECT_EQ(0, memcmp(bs_input.data(), bs_output.data(), bs_input.size()));
	}

	TEST(cbc_encrypt, cbc_example)
	{
		Cast256Context context;
		string key("KeyFor16BytesBlk");
		bs_string bs_key(key.begin(), key.end());
		cast256Init(&context, bs_key);

		string input("1234567890ABCDEFGH"); // 18 chars
		bs_string bs_input(input.begin(), input.end());

		const uint32_t input_size = input.size();

		bs_string crypto;
		crypto.resize(input_size);
		bs_string bs_output;
		bs_output.resize(input_size);

		bs_string iv = IVGenerator();

		crypto = cbc_encrypt(&context, bs_input, iv.data());

		bs_output = cbc_decrypt(&context, crypto, iv.data());

		EXPECT_EQ(0, memcmp(bs_input.data(), bs_output.data(), input_size));
	}

	TEST(cbc_encrypt, giant_random_text)
	{
		Cast256Context context;
		string key("KeyFor16BytesBlk");
		bs_string bs_key(key.begin(), key.end());
		cast256Init(&context, bs_key);

		string input;
		input.resize(rand() % 256 + 256);

		for (auto& ch : input)
		{
			ch = static_cast<char>(rand() % 94 + 32);
		}

		bs_string bs_input(input.begin(), input.end());

		const uint32_t input_size = input.size();

		bs_string crypto;
		crypto.resize(input_size);
		bs_string bs_output;
		bs_output.resize(input_size);

		bs_string iv = IVGenerator();

		crypto = cbc_encrypt(&context, bs_input, iv.data());

		bs_output = cbc_decrypt(&context, crypto, iv.data());

		EXPECT_EQ(0, memcmp(bs_input.data(), bs_output.data(), input_size));
	}
}