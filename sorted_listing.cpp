#include <iostream>
#include <string>
#include <stdexcept>
using namespace std;

struct Credential {
    string service;
    string username;
    string encryptedPass;
};

string xorCipher(string text, string key);

// Binary Search Tree ordered by service name for sorted service display.
struct bst {
    Credential data;
    bst *left;
    bst *right;
};

static bst *root = NULL;

// Post-order helper to free all BST nodes safely when rebuilding indexes.
static void clearBSTHelper(bst *r) {
    if (r != NULL) {
        clearBSTHelper(r->left);
        clearBSTHelper(r->right);
        delete r;
    }
}

void clearBST() {
    clearBSTHelper(root);
    root = NULL;
}

// Inserts a credential into the BST based on alphabetical service name order.
void insertBST(Credential cred) {
    bst *curr = new bst;
    curr->data = cred;
    curr->left = NULL;
    curr->right = NULL;

    if (root == NULL) {
        root = curr;
    } else {
        bst *p = root, *q = NULL;
        while (p != NULL) {
            q = p;
            if (curr->data.service > q->data.service) {
                p = p->right;
            } else {
                p = p->left;
            }
        }
        if (curr->data.service > q->data.service) {
            q->right = curr;
        } else {
            q->left = curr;
        }
    }
}

// Inorder traversal prints services in alphabetical order with passwords hidden.
static void inorderMaskedHelper(bst *r) {
    if (r != NULL) {
        inorderMaskedHelper(r->left);
        cout << "  -> Service: " << r->data.service
             << " | Username: " << r->data.username
             << " | Password: [LOCKED ********]\n";
        inorderMaskedHelper(r->right);
    }
}

void displaySortedMaskedBST() {
    if (root == NULL) {
        cout << "\nVault is empty.\n";
        return;
    }
    cout << "\nStored Services (Passwords Hidden)\n";
    inorderMaskedHelper(root);
}

// Inorder traversal decrypting and displaying every stored password safely.
static void inorderUnlockedHelper(bst *r, string masterKey) {
    if (r != NULL) {
        inorderUnlockedHelper(r->left, masterKey);
        string plainPass = "[DECRYPT ERROR]";
        try {
            plainPass = xorCipher(r->data.encryptedPass, masterKey);
        } catch (const exception &e) {
            plainPass = string("[ERROR: ") + e.what() + "]";
        }
        cout << "  -> Service: " << r->data.service
             << " | Username: " << r->data.username
             << " | Password: " << plainPass << "\n";
        inorderUnlockedHelper(r->right, masterKey);
    }
}

void displayAllUnlockedBST(string masterKey) {
    if (root == NULL) {
        cout << "\nVault is empty.\n";
        return;
    }
    cout << "\nAll Stored Credentials\n";
    inorderUnlockedHelper(root, masterKey);
}