#include <string>
using namespace std;

#define TABLE_SIZE 10

struct Credential {
    string service;
    string username;
    string encryptedPass;
};

// DS 3: Hash Table with separate chaining for fast service lookup.
struct HashNode {
    Credential data;
    HashNode *next;
};

static HashNode *chain[TABLE_SIZE];

static int hashKey(string service) {
    int sum = 0;
    for (int i = 0; i < (int)service.length(); i++) {
        // unsigned char keeps non-ASCII bytes positive, so the index is never negative
        sum += (int)(unsigned char)service[i];
    }
    return sum % TABLE_SIZE;
}

void initHash() {
    for (int i = 0; i < TABLE_SIZE; i++) {
        chain[i] = NULL;
    }
}

void clearHash() {
    for (int i = 0; i < TABLE_SIZE; i++) {
        HashNode *temp = chain[i];
        while (temp != NULL) {
            HashNode *del = temp;
            temp = temp->next;
            delete del;
        }
        chain[i] = NULL;
    }
}

void insertHash(Credential cred) {
    int idx = hashKey(cred.service);
    HashNode *newNode = new HashNode;
    newNode->data = cred;
    newNode->next = NULL;

    if (chain[idx] == NULL) {
        chain[idx] = newNode;
    } else {
        HashNode *temp = chain[idx];
        while (temp->next != NULL) {
            temp = temp->next;
        }
        temp->next = newNode;
    }
}

bool searchHash(string service, Credential &foundCred) {
    int idx = hashKey(service);
    HashNode *temp = chain[idx];
    while (temp != NULL) {
        if (temp->data.service == service) {
            foundCred = temp->data;
            return true;
        }
        temp = temp->next;
    }
    return false;
}
