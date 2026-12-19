// bst.cpp
// Binary Search Tree - sorted by service name.
// An inorder traversal prints the services in A-Z order.

#include <iostream>
#include <string>
using namespace std;

struct Credential {
    string service;
    string username;
    string encryptedPassword;
};

struct TreeNode {
    Credential data;
    TreeNode *left;
    TreeNode *right;
};

TreeNode *bstRoot = NULL;

string xorEncrypt(string text, string key);   // from encryption.cpp
// from display.cpp
void printTableHeader(string col1, string col2, string col3);
void printTableRow(string col1, string col2, string col3);
void printTableBorder();

// Recursive insert: smaller names go left, bigger names go right
TreeNode* insertNode(TreeNode *node, Credential c) {
    if (node == NULL) {
        TreeNode *newNode = new TreeNode;
        newNode->data = c;
        newNode->left = NULL;
        newNode->right = NULL;
        return newNode;
    }

    if (c.service < node->data.service) {
        node->left = insertNode(node->left, c);
    } else {
        node->right = insertNode(node->right, c);
    }
    return node;
}

void insertBST(Credential c) {
    bstRoot = insertNode(bstRoot, c);
}

// Inorder traversal (left, node, right) with the password hidden
void inorderMasked(TreeNode *node) {
    if (node == NULL) {
        return;
    }
    inorderMasked(node->left);
    printTableRow(node->data.service, node->data.username, "********");
    inorderMasked(node->right);
}

// Inorder traversal that decrypts and shows each password
void inorderUnlocked(TreeNode *node, string masterKey) {
    if (node == NULL) {
        return;
    }
    inorderUnlocked(node->left, masterKey);
    printTableRow(node->data.service, node->data.username,
                  xorEncrypt(node->data.encryptedPassword, masterKey));
    inorderUnlocked(node->right, masterKey);
}

void showAllMasked() {
    if (bstRoot == NULL) {
        cout << "[INFO]  Vault is empty.\n";
        return;
    }
    printTableHeader("Service", "Username", "Password");
    inorderMasked(bstRoot);
    printTableBorder();
}

void showAllUnlocked(string masterKey) {
    if (bstRoot == NULL) {
        cout << "[INFO]  Vault is empty.\n";
        return;
    }
    cout << "\n";
    printTableHeader("Service", "Username", "Password");
    inorderUnlocked(bstRoot, masterKey);
    printTableBorder();
}

// Postorder delete: delete children first, then the node
void deleteTree(TreeNode *node) {
    if (node == NULL) {
        return;
    }
    deleteTree(node->left);
    deleteTree(node->right);
    delete node;
}

void clearBST() {
    deleteTree(bstRoot);
    bstRoot = NULL;
}
