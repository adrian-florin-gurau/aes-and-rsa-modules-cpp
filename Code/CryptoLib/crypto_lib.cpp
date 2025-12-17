#define _CRT_SECURE_NO_WARNINGS
#include <stdio.h>
#include <malloc.h>
#include <memory.h>
#include <string.h>
#include <openssl/aes.h>
#include <openssl/rsa.h>
#include <openssl/sha.h>

#define MESSAGE_BLOCK_LENGTH 16
#define PASSWORD_PLAIN_FILE_NAME "wordlist.txt"
#define PASSWORD_ENC_FILE_NAME "wordlist_enc.txt"
#define PASSWORD_DEC_FILE_NAME "wordlist_dec.txt"
#define PASSWORD_SIG_FILE_NAME "wordlist_sig.txt"

class Cipher {
public:
	static unsigned char ALGO_AES_CBC;
	static unsigned char ALGO_RSA_PKCS1;
	static unsigned char MODE_ENCRYPT;
	static unsigned char MODE_DECRYPT;
	unsigned char algorithm;
	unsigned char mode;
protected:
	Cipher(unsigned char algorithm) {
		if (algorithm == ALGO_AES_CBC || algorithm == ALGO_RSA_PKCS1) {
			this->algorithm = algorithm;
		}
		else {
			this->algorithm = 0;
		}
		this->mode = 0;
	}
public:
	static Cipher create_instance(unsigned char algorithm) {
		return Cipher(algorithm);
	}

	void set_mode(unsigned char mode) {
		if (mode == MODE_ENCRYPT || mode == MODE_DECRYPT) {
			this->mode = mode;
		}
		else {
			this->mode = 0;
		}
	}

	virtual ~Cipher() {}
};

unsigned char Cipher::ALGO_AES_CBC = 1;
unsigned char Cipher::ALGO_RSA_PKCS1 = 2;
unsigned char Cipher::MODE_ENCRYPT = 3;
unsigned char Cipher::MODE_DECRYPT = 4;

class AESCBCCipher : public Cipher {
private:
	AES_KEY aes_key = {};
	unsigned char ivec[AES_BLOCK_SIZE] = { 0 };
public:
	AESCBCCipher() : Cipher(Cipher::ALGO_AES_CBC) {}

	void init_cipher(unsigned char* user_key, unsigned short int bit_key_length, unsigned short array_key_offset, unsigned char* iv, unsigned short array_iv_offset, unsigned char mode) {
		if (bit_key_length != 128 && bit_key_length != 192 && bit_key_length != 256) {
			printf("ERR: Key length should be 128, 192 or 256 bits!\n");
			return;
		}

		this->set_mode(mode);
		memcpy(this->ivec, iv + array_iv_offset, AES_BLOCK_SIZE);

		int result = (mode == MODE_ENCRYPT) ?
			AES_set_encrypt_key(user_key + array_key_offset, bit_key_length, &aes_key) :
			AES_set_decrypt_key(user_key + array_key_offset, bit_key_length, &aes_key);

		if (result) {
			printf("ERR: AES key initialization failed!\n");
			return;
		}
	}

	unsigned char* apply(unsigned char* in_buffer, unsigned short in_offset, unsigned short byte_in_length, unsigned short* byte_out_length) {
		return (this->mode == Cipher::MODE_ENCRYPT) ?
			encrypt(in_buffer, in_offset, byte_in_length, byte_out_length) :
			decrypt(in_buffer, in_offset, byte_in_length, *byte_out_length);
	}

private:
	unsigned char* encrypt(unsigned char* in_buffer, unsigned short in_offset, unsigned short byte_in_length, unsigned short* byte_out_length) {
		unsigned short int no_blocks_ciphertext = byte_in_length / AES_BLOCK_SIZE;
		if ((byte_in_length % AES_BLOCK_SIZE) != 0) {
			no_blocks_ciphertext += 1;
		}

		unsigned char* ciphertext = (unsigned char*)malloc(no_blocks_ciphertext * AES_BLOCK_SIZE);
		if (!ciphertext) return NULL;
		memset(ciphertext, 0x00, no_blocks_ciphertext * AES_BLOCK_SIZE);

		unsigned char ivec_backup[AES_BLOCK_SIZE];
		memcpy(ivec_backup, this->ivec, AES_BLOCK_SIZE);

		AES_cbc_encrypt(in_buffer + in_offset, ciphertext, byte_in_length, &(this->aes_key), ivec_backup, AES_ENCRYPT);

		*byte_out_length = no_blocks_ciphertext * AES_BLOCK_SIZE;
		return ciphertext;
	}

	unsigned char* decrypt(unsigned char* in_buffer, unsigned short in_offset, unsigned short byte_in_length, unsigned short byte_out_length) {
		unsigned char* restored = (unsigned char*)malloc(byte_in_length);
		if (!restored) return NULL;
		unsigned short int no_blocks_ciphertext = byte_in_length / AES_BLOCK_SIZE;

		unsigned char* decrypted_buffer = (unsigned char*)malloc(no_blocks_ciphertext * AES_BLOCK_SIZE);
		if (!decrypted_buffer) {
			free(restored);
			return NULL;
		}

		unsigned char ivec_backup[AES_BLOCK_SIZE];
		memcpy(ivec_backup, this->ivec, AES_BLOCK_SIZE);

		AES_cbc_encrypt(in_buffer + in_offset, decrypted_buffer, no_blocks_ciphertext * AES_BLOCK_SIZE, &(this->aes_key), ivec_backup, AES_DECRYPT);

		memcpy(restored, decrypted_buffer, byte_out_length);
		free(decrypted_buffer);

		return restored;
	}

public:
	~AESCBCCipher() {}
};

class RSACipher : public Cipher {
private:
	RSA* key_pair = NULL;
	static unsigned char PUBLIC_KEY;
	static unsigned char PRIVATE_KEY;
public:
	RSACipher() : Cipher(Cipher::ALGO_RSA_PKCS1) {}

	void init_cipher(unsigned char mode) {
		this->set_mode(mode);
	}

	int generate_key_pair(int bit_modulus_length, unsigned long public_exp) {
		if (this->key_pair != NULL) {
			RSA_free(this->key_pair);
			this->key_pair = NULL;
		}
		this->key_pair = RSA_generate_key(bit_modulus_length, public_exp, NULL, NULL);
		if (this->key_pair != NULL) {
			return 0;
		}
		return 1;
	}

	unsigned char* do_crypto(unsigned char* in_buffer, unsigned short in_offset, unsigned short byte_in_length, unsigned short* byte_out_length, unsigned char key_type) {
		if (!this->key_pair || !byte_out_length) {
			printf("ERR: The RSA key pair is not initialised OR the byte_out_length argument is NULL!\n");
			return NULL;
		}
		if (key_type != RSACipher::PUBLIC_KEY && key_type != RSACipher::PRIVATE_KEY) {
			printf("ERR: The key_type argument should be either RSACipher::PUBLIC_KEY or RSACipher::PRIVATE_KEY!\n");
			return NULL;
		}

		int key_size = RSA_size(this->key_pair);
		int max_input = key_size - RSA_PKCS1_PADDING_SIZE;

		if (byte_in_length > max_input) {
			printf("ERR: The byte_in_length cannot be greater than %d!\n", max_input);
			return NULL;
		}

		unsigned char* out_buffer = (unsigned char*)malloc(key_size);
		if (!out_buffer) return NULL;

		int enc_size = (key_type == RSACipher::PUBLIC_KEY) ?
			RSA_public_encrypt(byte_in_length, in_buffer + in_offset,
				out_buffer, this->key_pair, RSA_PKCS1_PADDING) :
			RSA_private_encrypt(byte_in_length, in_buffer + in_offset,
				out_buffer, this->key_pair, RSA_PKCS1_PADDING);

		if (enc_size != key_size) {
			free(out_buffer);
			*byte_out_length = 0;
			return NULL;
		}

		*byte_out_length = key_size;
		return out_buffer;
	}

	static void destroy_buffer(unsigned char** buffer, unsigned short* byte_length) {
		if (buffer && *buffer) {
			free(*buffer);
			*buffer = NULL;
		}
		if (byte_length) {
			*byte_length = 0;
		}
	}

	int init_from_external_rsa(RSA* external_rsa) {
		if (!external_rsa) return 1;

		if (key_pair) {
			RSA_free(key_pair);
			key_pair = NULL;
		}

		if (!RSA_up_ref(external_rsa)) {
			return 1;
		}

		key_pair = external_rsa;
		return 0;
	}

	unsigned char* sign(unsigned char* in_buffer, unsigned short in_offset, unsigned short byte_in_length, unsigned short* byte_out_length) {
		if (!this->key_pair || this->mode != Cipher::MODE_ENCRYPT) {
			printf("ERR: The RSA key pair is not initialised OR the mode is not set to Cipher::MODE_ENCRYPT!\n");
			return NULL;
		}

		SHA256_CTX sha_context;
		int result = SHA256_Init(&sha_context);
		if (!result) {
			printf("ERR: Error during SHA256_Init()!\n");
			return NULL;
		}

		unsigned short int remaining_length = byte_in_length;

		while (remaining_length > 0)
		{
			if (remaining_length > MESSAGE_BLOCK_LENGTH)
			{
				result = SHA256_Update(&sha_context,
					(unsigned char*)(in_buffer + in_offset + byte_in_length - remaining_length),
					MESSAGE_BLOCK_LENGTH);
				if (!result)
				{
					printf("ERR: Error during SHA256_Update() for %d bytes!\n", MESSAGE_BLOCK_LENGTH);
					return NULL;
				}
				remaining_length -= MESSAGE_BLOCK_LENGTH;
			}
			else
			{
				result = SHA256_Update(&sha_context,
					(unsigned char*)(in_buffer + in_offset + byte_in_length - remaining_length),
					remaining_length);
				if (!result)
				{
					printf("ERR: Error during SHA256_Update() for %d bytes!\n", remaining_length);
					return NULL;
				}
				remaining_length = 0;
			}
		}

		unsigned char message_digest[SHA256_DIGEST_LENGTH];
		result = SHA256_Final(message_digest, &sha_context);
		if (!result)
		{
			printf("ERR: Error during SHA256_Final()!\n");
			return NULL;
		}

		return this->do_crypto(message_digest, 0, SHA256_DIGEST_LENGTH, byte_out_length, RSACipher::PRIVATE_KEY);
	}

	~RSACipher() {
		if (this->key_pair) RSA_free(this->key_pair);
	}
};

unsigned char RSACipher::PUBLIC_KEY = 5;
unsigned char RSACipher::PRIVATE_KEY = 6;

unsigned char hex2byte(char hi, char lo) {
	unsigned char val = 0;
	if (hi >= '0' && hi <= '9') val += (hi - '0') << 4;
	else if (hi >= 'A' && hi <= 'F') val += (hi - 'A' + 10) << 4;
	else if (hi >= 'a' && hi <= 'f') val += (hi - 'a' + 10) << 4;

	if (lo >= '0' && lo <= '9') val += (lo - '0');
	else if (lo >= 'A' && lo <= 'F') val += (lo - 'A' + 10);
	else if (lo >= 'a' && lo <= 'f') val += (lo - 'a' + 10);

	return val;
}

int main() {

	// --- AES ---

	AESCBCCipher aes_obj = AESCBCCipher();
	unsigned char aes_key[16] = "ISM_adrian-2o26";
	unsigned char aes_iv[16] = {
		0x12, 0x45, 0x87, 0x1f, 0xa7, 0x8e, 0xff, 0x50,
		0xc3, 0xea, 0xbb, 0x67, 0x3d, 0x9a, 0x00, 0x21
	};
	aes_obj.init_cipher(aes_key, sizeof(aes_key) * 8, 0, aes_iv, 0, Cipher::MODE_ENCRYPT);

	unsigned short int passwordSizes[2000] = { 0 }; // could be in Heap
	unsigned short int noPasswordSizes = 0;

	FILE* plain_passwords_file = fopen(PASSWORD_PLAIN_FILE_NAME, "r");
	FILE* enc_passwords_file = fopen(PASSWORD_ENC_FILE_NAME, "w");
	unsigned char password_buffer[1000] = { 0 };
	unsigned short int buffer_size = 0;

	while (fscanf(plain_passwords_file, "%s", password_buffer) == 1) {
		buffer_size = (unsigned short)strlen((char*)password_buffer);

		unsigned short ciphertext_size = 0;
		unsigned char* ciphertext = aes_obj.apply(password_buffer, 0, buffer_size, &ciphertext_size);
		passwordSizes[noPasswordSizes++] = ciphertext_size; // important for decryption

		for (unsigned short i = 0; i < ciphertext_size; i++) {
			fprintf(enc_passwords_file, "%02X", ciphertext[i]);
		}
		fprintf(enc_passwords_file, "\n");

		free(ciphertext);
	}

	fclose(plain_passwords_file);
	fclose(enc_passwords_file);

	aes_obj.init_cipher(aes_key, sizeof(aes_key) * 8, 0, aes_iv, 0, Cipher::MODE_DECRYPT);

	FILE* enc_passwords_file1 = fopen(PASSWORD_ENC_FILE_NAME, "r");
	FILE* dec_passwords_file1 = fopen(PASSWORD_DEC_FILE_NAME, "w");
	unsigned char password_buffer1[2000] = { 0 };
	unsigned char ciphertext1[1000] = { 0 };
	unsigned short int buffer_size1 = 0;
	int k = 0;

	while (fscanf(enc_passwords_file1, "%s", password_buffer1) == 1) {
		buffer_size1 = (unsigned short)strlen((char*)password_buffer1);

		for (unsigned short i = 0; i < buffer_size1 / 2; i++) {
			ciphertext1[i] = hex2byte(password_buffer1[2 * i], password_buffer1[2 * i + 1]);
		}

		unsigned char* plaintext1 = aes_obj.apply(ciphertext1, 0, buffer_size1 / 2, (k < noPasswordSizes) ? (&passwordSizes[k]) : NULL);

		fprintf(dec_passwords_file1, "%.*s\n", passwordSizes[k], plaintext1);

		free(plaintext1);
		k++;
	}

	fclose(enc_passwords_file1);
	fclose(dec_passwords_file1);

	// --- RSA ---

	RSACipher rsa_obj = RSACipher();
	rsa_obj.init_cipher(Cipher::MODE_ENCRYPT);
	rsa_obj.generate_key_pair(2048, 65537);
	
	FILE* tbs_passwords_file = fopen(PASSWORD_PLAIN_FILE_NAME, "r");
	FILE* sig_passwords_file = fopen(PASSWORD_SIG_FILE_NAME, "w");
	unsigned char buffer[1000] = { 0 };
	unsigned short int size = 0;

	while (fscanf(tbs_passwords_file, "%s", buffer) == 1) {
		size = (unsigned short)strlen((char*)buffer);

		unsigned short actual_size = 0;
		unsigned char* actual = rsa_obj.sign(buffer, 0, size, &actual_size);

		for (unsigned short i = 0; i < actual_size; i++) {
			fprintf(sig_passwords_file, "%02X", actual[i]);
		}
		fprintf(sig_passwords_file, "\n");

		free(actual);
	}

	fclose(tbs_passwords_file);
	fclose(sig_passwords_file);

	return 0;
}