#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/crypto.h>
#define USER_FILE "users.db"
#define USER_LEN 32
#define SALT_LEN 16
#define HASH_LEN 32
#define KEY_LEN 32
#define ITERATIONS 600000
#define MAX_DATA 8192
typedef struct
{
 char username[USER_LEN];
 unsigned char salt[SALT_LEN];
 unsigned char hash[HASH_LEN];
} User;
void get_input(char *msg, char *buf, 
int size) {
 printf("%s", msg);
 if (fgets(buf, size, stdin) == 
NULL)
 {
 buf[0] = '\0';
 return;
 }
 buf[strcspn(buf, "\n")] = '\0';
}
int valid_username(char *name)
{
 int i;
 if (strlen(name) == 0 || strlen(
name) >= USER_LEN)
 return 0;
 for (i = 0; name[i]; i++)
 {
 if (!isalnum((unsigned 
char)name[i]) && name[i] != '_')
 return 0;
 }
 return 1;
}
int derive_keys(char *password, 
unsigned char *salt,
 unsigned char *output)
{ return PKCS5_PBKDF2_HMAC(
 password, strlen(password), 
salt, SALT_LEN,
 ITERATIONS, EVP_sha256(), 64, 
output);
}
/* Corrected user lookup function */
int find_user(char *name, User *u)
{
 FILE *fp = fopen(USER_FILE, "rb");
 User temp;
 if (!fp)
 return 0;
 while (fread(&temp, sizeof(User), 
1, fp) == 1)
 {
 if (strcmp(temp.username, 
name) == 0)
 {
 *u = temp;
 fclose(fp);
 return 1;
 }
 }
 fclose(fp);
 return 0;
}
void register_user() {
 User u;
 char password[128], confirm[128];
 unsigned char keys[64];
 get_input("Enter username: ", u.
username, USER_LEN);
 if (!valid_username(u.username))
 {
 printf("Invalid username. Use 
letters, numbers or _.\n");
 return;
 }
 if (find_user(u.username, &u))
 {
 printf("Username already 
exists!\n");
 return;
 }
 get_input("Create password: ", 
password, sizeof(password));
 get_input("Confirm password: ", 
confirm, sizeof(confirm));
 if (strlen(password) < 8 || 
strcmp(password, confirm) != 0)
 {
 printf("Password must contain at least 8 characters "
 "and both entries must 
match.\n");
 return;
 }
 if (RAND_bytes(u.salt, SALT_LEN) 
!= 1 ||
 derive_keys(password, u.salt, 
keys) != 1)
 {
 printf("Security operation 
failed.\n");
 OPENSSL_cleanse(keys, sizeof(
keys));
 return;
 }
 memcpy(u.hash, keys, HASH_LEN);
 FILE *fp = fopen(USER_FILE, "ab");
 if (!fp)
 {
 printf("Unable to create user 
file.\n");
 OPENSSL_cleanse(keys, sizeof(
keys));
 return;
 }
 if (fwrite(&u, sizeof(User), 1, fp) != 1)
 printf("Unable to save user 
details.\n");
 else
 printf("Registration 
successful!\n");
 fclose(fp);
 OPENSSL_cleanse(keys, sizeof(
keys));
}
int login_user(char *name, unsigned 
char *key)
{
 User u;
 char password[128];
 unsigned char keys[64];
 get_input("Enter username: ", 
name, USER_LEN);
 get_input("Enter password: ", 
password, sizeof(password));
 if (!find_user(name, &u))
 {
 printf("User not found!\n");
 return 0;
 }
 if (derive_keys(password, u.salt, keys) != 1)
 return 0;
 if (CRYPTO_memcmp(keys, u.hash, 
HASH_LEN) != 0)
 {
 printf("Invalid password!\n");
 OPENSSL_cleanse(keys, sizeof(
keys));
 return 0;
 }
 memcpy(key, keys + HASH_LEN, 
KEY_LEN);
 OPENSSL_cleanse(keys, sizeof(
keys));
 printf("Login successful!\n");
 return 1;
}
void vault_name(char *name, char 
*path)
{
 snprintf(path, 64, "vault_%s.dat",
 name);
}
int encrypt_data(char *plain, int len,
 unsigned char *key, 
char *path) {
 unsigned char nonce[12], tag[16];
 unsigned char *cipher;
 int outlen, final_len;
 EVP_CIPHER_CTX *ctx = 
EVP_CIPHER_CTX_new();
 if (!ctx || RAND_bytes(nonce, 
sizeof(nonce)) != 1)
 {
 EVP_CIPHER_CTX_free(ctx);
 return 0;
 }
 cipher = malloc(len + 16);
 if (!cipher)
 {
 EVP_CIPHER_CTX_free(ctx);
 return 0;
 }
 if (EVP_EncryptInit_ex(ctx, 
EVP_aes_256_gcm(),
 NULL, NULL,
 NULL) != 1 ||
 EVP_EncryptInit_ex(ctx, NULL, 
NULL, key, nonce) != 1 ||
 EVP_EncryptUpdate(ctx, cipher,
 &outlen,
 (unsigned char *)plain, len) != 1 ||
 EVP_EncryptFinal_ex(ctx, 
cipher + outlen, &final_len) != 1 ||
 EVP_CIPHER_CTX_ctrl(ctx, 
EVP_CTRL_GCM_GET_TAG, 16, tag) != 1)
 {
 free(cipher);
 EVP_CIPHER_CTX_free(ctx);
 return 0;
 }
 FILE *fp = fopen(path, "wb");
 if (!fp)
 {
 free(cipher);
 EVP_CIPHER_CTX_free(ctx);
 return 0;
 }
 int ok =
 fwrite(nonce, 1, 12, fp) == 
12 &&
 fwrite(tag, 1, 16, fp) == 16 
&&
 fwrite(cipher, 1, outlen + 
final_len, fp)
 == (size_t)(outlen + 
final_len);
 fclose(fp);
 free(cipher); EVP_CIPHER_CTX_free(ctx);
 return ok;
}
char *decrypt_data(unsigned char 
*filedata, int len,
 unsigned char *key)
{
 unsigned char *plain;
 int outlen, final_len;
 if (len < 28)
 return NULL;
 int cipher_len = len - 28;
 plain = malloc(cipher_len + 1);
 if (!plain)
 return NULL;
 EVP_CIPHER_CTX *ctx = 
EVP_CIPHER_CTX_new();
 if (!ctx)
 {
 free(plain);
 return NULL;
 }
 int ok =
 EVP_DecryptInit_ex(ctx, 
EVP_aes_256_gcm(), NULL, NULL,
 NULL) == 1 &&
 EVP_DecryptInit_ex(ctx, NULL, 
NULL, key, filedata) == 1 &&
 EVP_DecryptUpdate(ctx, plain, 
&outlen,
 filedata + 
28, cipher_len) == 1 &&
 EVP_CIPHER_CTX_ctrl(ctx, 
EVP_CTRL_GCM_SET_TAG,
 16, 
filedata + 12) == 1 &&
 EVP_DecryptFinal_ex(ctx, 
plain + outlen, &final_len) == 1;
 EVP_CIPHER_CTX_free(ctx);
 if (!ok)
 {
 free(plain);
 return NULL;
 }
 plain[outlen + final_len] = '\0';
 return (char *)plain;
}
char *read_vault(char *path, unsigned 
char *key)
{
 FILE *fp = fopen(path, "rb"); if (!fp)
 return calloc(1, 1);
 fseek(fp, 0, SEEK_END);
 long size = ftell(fp);
 rewind(fp);
 if (size < 28 || size > MAX_DATA 
+ 28)
 {
 fclose(fp);
 return NULL;
 }
 unsigned char *data = malloc(
size);
 if (!data)
 {
 fclose(fp);
 return NULL;
 }
 int ok = fread(data, 1, size, fp) 
== (size_t)size;
 fclose(fp);
 if (!ok)
 {
 free(data);
 return NULL;
 } char *plain = decrypt_data(data, (
int)size, key);
 free(data);
 return plain;
}
void add_data(char *path, unsigned 
char *key)
{
 char entry[1024];
 char *old = read_vault(path, key);
 if (!old)
 {
 printf("Unable to read or 
verify vault.\n");
 return;
 }
 get_input("Enter confidential 
data: ", entry, sizeof(entry));
 if (strlen(entry) == 0)
 {
 printf("Empty data cannot be 
stored.\n");
 free(old);
 return;
 }
 size_t oldlen = strlen(old); size_t newlen = strlen(entry);
 if (oldlen + newlen + 2 > 
MAX_DATA)
 {
 printf("Vault storage limit 
reached.\n");
 free(old);
 return;
 }
 char *combined = malloc(oldlen + 
newlen + 2);
 if (!combined)
 {
 free(old);
 return;
 }
 snprintf(combined, oldlen + 
newlen + 2, "%s%s%s",
 old, oldlen ? "\n" : "", 
entry);
 if (encrypt_data(combined, (
int)strlen(combined), key, path))
 printf("Data encrypted and 
saved successfully!\n");
 else
 printf("Unable to save data.\
n"); free(old);
 free(combined);
}
void view_data(char *path, unsigned 
char *key)
{
 char *data = read_vault(path, 
key);
 if (!data)
 {
 printf("Unable to decrypt 
data or vault is corrupted.\n");
 return;
 }
 if (strlen(data) == 0)
 printf("No stored data found.\
n");
 else
 printf("\n--- YOUR PROTECTED 
DATA ---\n%s\n", data);
 free(data);
}
void dashboard(char *name, unsigned 
char *key)
{
 char path[64]; char choice[20];
 vault_name(name, path);
 while (1)
 {
 printf("\n===== SECURE DATA 
VAULT =====\n");
 printf("1. Add confidential 
data\n");
 printf("2. View protected 
data\n");
 printf("3. Logout\n");
 get_input("Enter choice: ", 
choice, sizeof(choice));
 if (strcmp(choice, "1") == 0)
 add_data(path, key);
 else if (strcmp(choice, "2") 
== 0)
 view_data(path, key);
 else if (strcmp(choice, "3") 
== 0)
 {
 printf("Logged out 
successfully.\n");
 break;
 }
 else
 printf("Invalid choice!\ n");
 }
 OPENSSL_cleanse(key, KEY_LEN);
}
int main()
{
 char choice[20], username[
USER_LEN];
 unsigned char key[KEY_LEN];
 while (1)
 {
 printf("\
n================================\n");
 printf(" SECURE FILE STORAGE 
SYSTEM\n");
 printf(
"================================\n");
 printf("1. Register User\n");
 printf("2. Login\n");
 printf("3. Exit\n");
 get_input("Enter your choice: 
", choice, sizeof(choice));
 if (strcmp(choice, "1") == 0)
 register_user();
 else if (strcmp(choice, "2") 
== 0) {
 if (login_user(username, 
key))
 dashboard(username, 
key);
 }
 else if (strcmp(choice, "3") 
== 0)
 {
 printf("Thank you!\n");
 break;
 }
 else
 printf("Invalid choice!\
n");
 }
 return 0;
} 

OUTPUT
================================
 SECURE FILE STORAGE SYSTEM
================================
1. Register User
2. Login
3. Exit
Enter your choice: 1
Enter username: student
Create password: ********
Confirm password: ********
Registration successful!
================================
 SECURE FILE STORAGE SYSTEM
================================
1. Register User
2. Login
3. Exit
Enter your choice: 2
Enter username: student
Enter password: ********
Login successful!
===== SECURE DATA VAULT =====
1. Add confidential data
2. View protected data 3. Logout
Enter choice: 1
Enter confidential data: My project 
information
Data encrypted and saved successfully!
===== SECURE DATA VAULT =====
1. Add confidential data
2. View protected data
3. Logout
Enter choice: 2
--- YOUR PROTECTED DATA ---
My project information
===== SECURE DATA VAULT =====
1. Add confidential data
2. View protected data
3. Logout
Enter choice: 3
Logged out successfully!
================================
 SECURE FILE STORAGE SYSTEM
================================
1. Register User
2. Login 3. Exit
Enter your choice: 3
Thank you!
