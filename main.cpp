#include <iostream>
#include <string>
#include <limits>
#include <stdexcept>
using namespace std;

struct Credential {
    string service;
    string username;
    string encryptedPass;
};

struct NodeView {
    Credential cred;
    NodeView *next;
};

// External functions across VaultX .cpp modules
string xorCipher(string text, string key);
bool loadVault(string &masterKey);
void saveVault(string masterKey);

void insertEndList(Credential cred);
bool deleteByService(string srv, Credential &removedCred);
NodeView* collectListSnapshot();
void freeListSnapshot(NodeView *head);

void clearBST();
void insertBST(Credential cred);
void displaySortedMaskedBST();
void displayAllUnlockedBST(string masterKey);

void initHash();
void clearHash();
void insertHash(Credential cred);
bool searchHash(string service, Credential &foundCred);

bool isUndoStackEmpty();
void pushUndoStack(Credential cred);
bool popUndoStack(Credential &outCred);

void enqueueAuditLog(string msg);
void displayAuditLogs();

void analyzePasswordReuseDFS(string startService);

// Resets cin error flags and discards invalid leftover characters on the line.
void clearInputStream() {
    cin.clear();
    cin.ignore(numeric_limits<streamsize>::max(), '\n');
}

// Safely reads an integer from cin; returns false if non-numeric input was entered.
bool readIntSafe(int &value) {
    if (cin >> value) {
        return true;
    }
    clearInputStream();
    return false;
}

// Keeps BST and Hash Table synchronized with the primary list after mutations.
void syncAllIndexes() {
    clearBST();
    clearHash();
    NodeView *snap = collectListSnapshot();
    NodeView *p = snap;
    while (p != NULL) {
        insertBST(p->cred);
        insertHash(p->cred);
        p = p->next;
    }
    freeListSnapshot(snap);
}

int main() {
    initHash();
    string masterKey = "";

    try {
        if (!loadVault(masterKey)) {
            while (masterKey.empty()) {
                cout << "\nWelcome to VaultX\n";
                cout << "Create your Master Key: ";
                cin >> masterKey;
                if (cin.fail() || masterKey.empty()) {
                    clearInputStream();
                    masterKey = "";
                    cout << "[ERROR] Master Key cannot be empty. Try again.\n";
                }
            }
            saveVault(masterKey);
            enqueueAuditLog("Created new Master Key.");
            cout << "[SAVED] Master Key initialized locally.\n";
        } else {
            enqueueAuditLog("Vault unlocked with Master Key.");
        }
    } catch (const exception &e) {
        cout << "\n[CRITICAL ERROR] Startup failed: " << e.what() << "\n";
        return 1;
    }

    int choice = 0;
    do {
        cout << "\nVaultX Menu\n";
        cout << "1. Add Password\n";
        cout << "2. View All Services (Masked)\n";
        cout << "3. Unlock Password (Specific Service or All)\n";
        cout << "4. Delete Password\n";
        cout << "5. Undo Last Delete\n";
        cout << "6. Check Password Reuse Risk\n";
        cout << "7. View Audit Log\n";
        cout << "8. Exit\n";
        cout << "Choice: ";

        if (!readIntSafe(choice)) {
            cout << "[ERROR] Please enter a valid number (1-8).\n";
            continue;
        }

        switch (choice) {
            case 1: {
                Credential cred;
                string plainPass;

                cout << "Service Name: ";
                cin >> cred.service;
                cout << "Username/Email: ";
                cin >> cred.username;
                cout << "Password: ";
                cin >> plainPass;

                if (cin.fail() || cred.service.empty() || cred.username.empty() || plainPass.empty()) {
                    clearInputStream();
                    cout << "[ERROR] Service name, username, and password are all required.\n";
                    break;
                }

                try {
                    cred.encryptedPass = xorCipher(plainPass, masterKey);
                    insertEndList(cred);
                    insertBST(cred);
                    insertHash(cred);
                    saveVault(masterKey);
                    enqueueAuditLog("Added credential for " + cred.service);
                    cout << "[SUCCESS] Stored securely.\n";
                } catch (const exception &e) {
                    cout << "[ERROR] Could not encrypt or store credential: " << e.what() << "\n";
                }
                break;
            }
            case 2: {
                displaySortedMaskedBST();
                enqueueAuditLog("Viewed masked service list.");
                break;
            }
            case 3: {
                int viewMode = 0;
                cout << "\n1. Specific Service Name\n";
                cout << "2. All Stored Passwords\n";
                cout << "Select option: ";

                if (!readIntSafe(viewMode)) {
                    cout << "[ERROR] Please enter 1 or 2.\n";
                    break;
                }

                if (viewMode == 1) {
                    string srv, keyCheck;
                    cout << "Enter Service Name: ";
                    cin >> srv;

                    Credential found;
                    if (!searchHash(srv, found)) {
                        cout << "[NOT FOUND] No entry for " << srv << "\n";
                        break;
                    }

                    cout << "Username: " << found.username << "\n";
                    cout << "Enter Master Key to reveal password: ";
                    cin >> keyCheck;

                    if (keyCheck != masterKey) {
                        cout << "[DENIED] Invalid Master Key.\n";
                        enqueueAuditLog("Failed unlock attempt on " + srv);
                        break;
                    }

                    try {
                        cout << "Password: " << xorCipher(found.encryptedPass, masterKey) << "\n";
                        enqueueAuditLog("Unlocked password for " + srv);
                    } catch (const exception &e) {
                        cout << "[ERROR] Failed to decrypt password: " << e.what() << "\n";
                    }
                } else if (viewMode == 2) {
                    string keyCheck;
                    cout << "Enter Master Key to reveal all passwords: ";
                    cin >> keyCheck;

                    if (keyCheck != masterKey) {
                        cout << "[DENIED] Invalid Master Key.\n";
                        enqueueAuditLog("Failed unlock attempt for all passwords.");
                        break;
                    }

                    displayAllUnlockedBST(masterKey);
                    enqueueAuditLog("Unlocked all stored passwords.");
                } else {
                    cout << "[ERROR] Invalid option. Choose 1 or 2.\n";
                }
                break;
            }
            case 4: {
                string srv;
                cout << "Enter Service Name to delete: ";
                cin >> srv;

                Credential removed;
                if (!deleteByService(srv, removed)) {
                    cout << "[NOT FOUND] Service not in vault.\n";
                    break;
                }

                pushUndoStack(removed);
                syncAllIndexes();
                saveVault(masterKey);
                enqueueAuditLog("Deleted " + srv);
                cout << "[DELETED] Credential removed.\n";
                break;
            }
            case 5: {
                Credential restored;
                if (!popUndoStack(restored)) {
                    cout << "[EMPTY] Nothing to undo.\n";
                    break;
                }

                insertEndList(restored);
                syncAllIndexes();
                saveVault(masterKey);
                enqueueAuditLog("Restored " + restored.service);
                cout << "[RESTORED] " << restored.service << " recovered.\n";
                break;
            }
            case 6: {
                string srv;
                cout << "Enter Service Name to analyze: ";
                cin >> srv;
                analyzePasswordReuseDFS(srv);
                enqueueAuditLog("Checked password reuse for " + srv);
                break;
            }
            case 7: {
                displayAuditLogs();
                break;
            }
            case 8: {
                cout << "Locking VaultX...\n";
                break;
            }
            default: {
                cout << "[ERROR] Invalid choice. Select between 1 and 8.\n";
            }
        }
    } while (choice != 8);

    return 0;
}