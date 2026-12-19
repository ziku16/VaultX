// hash_table.cpp
// Hash Table with chaining - finds a service by name quickly.
// Each slot holds a small linked list of the services that hash to it.

#include <string>
using namespace std;

const int TABLE_SIZE = 10;

struct Credential {
    string service;
    string username;
    string encryptedPassword;
};

struct HashNode {
    Credential data;
    HashNode *next;
};

HashNode *hashTable[TABLE_SIZE];   // global array, so every slot starts as NULL

// Adds up the characters of the name and takes the remainder
int hashFunction(string service) {
    int sum = 0;
    for (int i = 0; i < (int)service.length(); i++) {
        sum = sum + service[i];
    }
    int index = sum % TABLE_SIZE;
    if (index < 0) {
        index = -index;   // letters like 'é' can make the sum negative
    }
    return index;
}

// Inserts at the front of the chain (simplest way)
void insertHash(Credential c) {
    int index = hashFunction(c.service);
    HashNode *newNode = new HashNode;
    newNode->data = c;
    newNode->next = hashTable[index];
    hashTable[index] = newNode;
}

bool searchHash(string service, Credential &found) {
    int index = hashFunction(service);
    HashNode *temp = hashTable[index];
    while (temp != NULL) {
        if (temp->data.service == service) {
            found = temp->data;
            return true;
        }
        temp = temp->next;
    }
    return false;
}

void clearHashTable() {
    for (int i = 0; i < TABLE_SIZE; i++) {
        while (hashTable[i] != NULL) {
            HashNode *temp = hashTable[i];
            hashTable[i] = hashTable[i]->next;
            delete temp;
        }
    }
}
