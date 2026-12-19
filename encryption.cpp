// encryption.cpp
// Simple XOR encryption, hex conversion, and master key hashing.
// Note: XOR is easy to understand but it is NOT strong encryption.

#include <string>
using namespace std;

// XOR each character with a character of the key (the key repeats).
// Doing it twice gives back the original text, so this also decrypts.
string xorEncrypt(string text, string key) {
    string result = text;
    int keyLength = key.length();
    for (int i = 0; i < (int)text.length(); i++) {
        result[i] = text[i] ^ key[i % keyLength];
    }
    return result;
}

// Encrypted text can contain strange characters, so we save it as hex.
// Example: "A" (65) becomes "41"
string toHex(string text) {
    string digits = "0123456789ABCDEF";
    string result = "";
    for (int i = 0; i < (int)text.length(); i++) {
        int value = (unsigned char)text[i];   // 0 to 255
        result = result + digits[value / 16];
        result = result + digits[value % 16];
    }
    return result;
}

// Returns the value of one hex digit, or -1 if it is not a hex digit
int hexDigitValue(char c) {
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

// Turns hex back into text. Returns false if the hex is broken.
bool fromHex(string hex, string &result) {
    result = "";
    if (hex.length() % 2 != 0) {
        return false;
    }
    for (int i = 0; i < (int)hex.length(); i = i + 2) {
        int high = hexDigitValue(hex[i]);
        int low = hexDigitValue(hex[i + 1]);
        if (high == -1 || low == -1) {
            return false;
        }
        result = result + (char)(high * 16 + low);
    }
    return true;
}

// Turns the master key into a number. We save this number in the file
// instead of the key, and compare numbers to check if a key is correct.
unsigned long hashMasterKey(string key) {
    unsigned long hash = 7;
    for (int i = 0; i < (int)key.length(); i++) {
        hash = hash * 31 + (unsigned char)key[i];
    }
    return hash;
}
