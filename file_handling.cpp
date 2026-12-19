// file_handling.cpp
// Saves and loads the vault file (vaultx_data.txt).
//
// File format:
//   line 1:      hash of the master key
//   other lines: service|username|encrypted password in hex

#include <iostream>
#include <fstream>
#include <string>
using namespace std;

const int MAX_CREDENTIALS = 100;
const string FILE_NAME = "vaultx_data.txt";

struct Credential {
    string service;
    string username;
    string encryptedPassword;
};

// from linked_list.cpp
void addToList(Credential c);
bool isInList(string service);
int copyListToArray(Credential arr[]);
// from encryption.cpp
string toHex(string text);
bool fromHex(string hex, string &result);
unsigned long hashMasterKey(string key);

// True if the vault file exists and is not empty
bool vaultFileExists() {
    ifstream file(FILE_NAME);
    string firstLine;
    if (!getline(file, firstLine)) {
        return false;
    }
    return firstLine != "";
}

// Compares the hash of the typed key with the hash saved in the file
bool checkMasterKey(string key) {
    ifstream file(FILE_NAME);
    string savedHash;
    getline(file, savedHash);
    return savedHash == to_string(hashMasterKey(key));
}

// Splits "service|username|password" into 3 parts.
// Returns false if the line does not have exactly 3 parts.
bool splitLine(string line, string parts[3]) {
    parts[0] = "";
    parts[1] = "";
    parts[2] = "";
    int part = 0;
    for (int i = 0; i < (int)line.length(); i++) {
        if (line[i] == '|') {
            part++;
            if (part > 2) {
                return false;
            }
        } else {
            parts[part] = parts[part] + line[i];
        }
    }
    return part == 2;
}

void loadVault() {
    ifstream file(FILE_NAME);
    string line;
    getline(file, line);   // skip line 1 (master key hash)

    int lineNumber = 1;
    while (getline(file, line)) {
        lineNumber++;
        if (line == "") {
            continue;
        }

        string parts[3];
        Credential c;
        if (!splitLine(line, parts) || parts[0] == "" || !fromHex(parts[2], c.encryptedPassword)) {
            cout << "Warning: skipped broken line " << lineNumber << " in the vault file.\n";
            continue;
        }
        c.service = parts[0];
        c.username = parts[1];

        if (isInList(c.service)) {
            cout << "Warning: skipped duplicate service '" << c.service
                 << "' on line " << lineNumber << ".\n";
            continue;
        }
        addToList(c);
    }
}

void saveVault(string key) {
    ofstream file(FILE_NAME);
    if (!file.is_open()) {
        cout << "Error: could not save the vault file.\n";
        return;
    }

    file << hashMasterKey(key) << "\n";

    Credential arr[MAX_CREDENTIALS];
    int count = copyListToArray(arr);
    for (int i = 0; i < count; i++) {
        file << arr[i].service << "|" << arr[i].username << "|"
             << toHex(arr[i].encryptedPassword) << "\n";
    }
}
