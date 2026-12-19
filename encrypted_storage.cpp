// Encrypts credentials (XOR cipher + hex) and saves/loads the vault file vaultx_data.txt.
#include <iostream>
#include <fstream>
#include <string>
#include <cstdlib>
#include <stdexcept>
using namespace std;

// Core record representing a single stored login entry in VaultX.
struct Credential {
    string service;
    string username;
    string encryptedPass;
};

// Full definition needed here because saveVault() accesses ->cred and ->next
struct NodeView {
    Credential cred;
    NodeView *next;
};

void clearVaultList();
void insertEndList(Credential cred);
bool existsInList(string srv);
void syncAllIndexes();
NodeView* collectListSnapshot();
void freeListSnapshot(NodeView *head);
string readMaskedPassword(const string &prompt);

// Reversible XOR cipher; guards against an empty master key to avoid modulo by zero.
string xorCipher(string text, string key) {
    if (key.empty()) {
        throw invalid_argument("Master key cannot be empty.");
    }
    string result = text;
    for (int i = 0; i < (int)text.length(); i++) {
        result[i] = text[i] ^ key[i % (int)key.length()];
    }
    return result;
}

// Converts encrypted bytes into 2-digit uppercase hex characters for safe text storage.
string toHex(string input) {
    string hexChars = "0123456789ABCDEF";
    string output = "";
    for (int i = 0; i < (int)input.length(); i++) {
        unsigned char c = input[i];
        output += hexChars[c >> 4];
        output += hexChars[c & 0x0F];
    }
    return output;
}

// Converts hex string back into raw bytes; throws if hex format or length is invalid.
string fromHex(string hex) {
    if (hex.length() % 2 != 0) {
        throw runtime_error("Corrupted hex data: odd length.");
    }
    string output = "";
    for (int i = 0; i < (int)hex.length(); i += 2) {
        string byteStr = hex.substr(i, 2);
        char c = (char)stoi(byteStr, NULL, 16);
        output += c;
    }
    return output;
}

void saveVault(string masterKey);

// Loads existing vault records from vaultx_data.txt and verifies the Master Key.
bool loadVault(string &masterKey) {
    ifstream in("vaultx_data.txt");
    if (!in.is_open()) {
        return false; // First run or no vault file present yet
    }

    string verifyHex;
    if (!getline(in, verifyHex) || verifyHex.empty()) {
        cout << "\n[WARNING] Vault file is empty or unreadable.\n";
        in.close();
        return false;
    }

    // Masked input so the Master Key is never echoed to the screen
    string attempt = readMaskedPassword("\n  ❯ Enter Master Key to unlock vault: ");

    if (attempt.empty()) {
        cout << "\n[ERROR] Invalid Master Key input.\n";
        in.close();
        exit(1);
    }

    try {
        if (xorCipher(fromHex(verifyHex), attempt) != "VAULTX_OK") {
            cout << "\n[ACCESS DENIED] Incorrect Master Key!\n";
            in.close();
            exit(1);
        }
    } catch (const exception &e) {
        cout << "\n[ERROR] Vault verification data is corrupted (" << e.what() << ").\n";
        in.close();
        exit(1);
    }

    masterKey = attempt;
    clearVaultList();

    string line;
    int lineNum = 1;
    while (getline(in, line)) {
        lineNum++;
        if (line.empty()) continue;

        size_t p1 = line.find('|');
        size_t p2 = line.find('|', p1 + 1);
        if (p1 == string::npos || p2 == string::npos) {
            cout << "[WARNING] Skipped malformed record at line " << lineNum << ".\n";
            continue;
        }

        try {
            Credential cred;
            cred.service = line.substr(0, p1);
            cred.username = line.substr(p1 + 1, p2 - p1 - 1);
            cred.encryptedPass = fromHex(line.substr(p2 + 1));

            if (cred.service.empty()) {
                cout << "[WARNING] Skipped record with empty service name at line " << lineNum << ".\n";
                continue;
            }
            if (existsInList(cred.service)) {
                cout << "[WARNING] Skipped duplicate service '" << cred.service
                     << "' at line " << lineNum << " (keeping the first entry).\n";
                continue;
            }
            insertEndList(cred);
        } catch (const exception &e) {
            cout << "[WARNING] Skipped corrupted entry at line " << lineNum << " (" << e.what() << ").\n";
        }
    }
    in.close();

    syncAllIndexes();
    return true;
}

// Writes master key verification token and all linked list credentials to disk.
void saveVault(string masterKey) {
    ofstream out("vaultx_data.txt");
    if (!out.is_open()) {
        cout << "\n[ERROR] Unable to write to vaultx_data.txt. Check file permissions.\n";
        return;
    }

    try {
        out << toHex(xorCipher("VAULTX_OK", masterKey)) << "\n";

        NodeView *snap = collectListSnapshot();
        NodeView *curr = snap;
        while (curr != NULL) {
            out << curr->cred.service << "|"
                << curr->cred.username << "|"
                << toHex(curr->cred.encryptedPass) << "\n";
            curr = curr->next;
        }
        freeListSnapshot(snap);
    } catch (const exception &e) {
        cout << "\n[ERROR] Failed while saving vault data: " << e.what() << "\n";
    }

    out.close();
}