#include <iostream>
#include <string>
#include <limits>
#include <stdexcept>
#include <cstdlib>
#include <termios.h>
#include <unistd.h>
using namespace std;

// ANSI Terminal Colors (minimalist palette for dark Linux terminals)
#define RESET   "\033[0m"
#define BOLD    "\033[1m"
#define DIM     "\033[2m"
#define CYAN    "\033[36m"
#define GREEN   "\033[32m"
#define YELLOW  "\033[33m"
#define RED     "\033[31m"
#define WHITE   "\033[97m"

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

void pushUndoStack(Credential cred);
bool popUndoStack(Credential &outCred);

void enqueueAuditLog(string msg);
void displayAuditLogs();

void analyzePasswordReuseDFS(string startService);
void generateSecurityMST(string masterKey);

// Clears the terminal screen
void clearScreen() {
    cout << "\033[2J\033[H";
}

// Resets cin error flags and discards leftover input on the current line
void clearInputStream() {
    cin.clear();
    cin.ignore(numeric_limits<streamsize>::max(), '\n');
}

// Safely reads an integer from cin; returns false on non-numeric input
bool readIntSafe(int &value) {
    if (cin >> value) {
        clearInputStream();
        return true;
    }
    clearInputStream();
    return false;
}

// Reads a secret string from the terminal while echoing '*' per character.
// Handles Backspace/Delete and falls back to reading a full line if stdin is not a TTY.
string readMaskedPassword(const string &prompt) {
    cout << prompt;
    cout.flush();

    if (!isatty(STDIN_FILENO)) {
        string token;
        getline(cin, token);
        return token;
    }

    termios oldt{}, newt{};
    if (tcgetattr(STDIN_FILENO, &oldt) != 0) {
        string token;
        getline(cin, token);
        return token;
    }

    newt = oldt;
    newt.c_lflag &= static_cast<tcflag_t>(~(ICANON | ECHO));
    tcsetattr(STDIN_FILENO, TCSANOW, &newt);

    string secret;
    char ch;
    while (read(STDIN_FILENO, &ch, 1) == 1) {
        if (ch == '\n' || ch == '\r') {
            cout << "\n";
            break;
        }
        if (ch == 127 || ch == '\b') {
            if (!secret.empty()) {
                secret.pop_back();
                cout << "\b \b";
                cout.flush();
            }
        } else if (ch == 3) {
            secret.clear();
            cout << "\n";
            break;
        } else if (static_cast<unsigned char>(ch) >= 32) {
            secret.push_back(ch);
            cout << "*";
            cout.flush();
        }
    }

    tcsetattr(STDIN_FILENO, TCSANOW, &oldt);
    return secret;
}

// Pauses after an action so the user can read the output before menu redraw
void pausePrompt() {
    cout << "\n" << DIM << "Press Enter to continue..." << RESET;
    cin.get();
}

void printBanner() {
    cout << CYAN << BOLD;
    cout << "╔══════════════════════════════════════════════╗\n";
    cout << "║              " << WHITE << "V A U L T X" << CYAN << "                     ║\n";
    cout << "║   " << DIM << RESET << CYAN << "Local Encrypted Password Manager" << BOLD << "           ║\n";
    cout << "╚══════════════════════════════════════════════╝\n" << RESET;
}

void printMenu() {
    cout << "\n" << CYAN << "┌──────────────────────────────────────────────┐\n";
    cout << "│" << BOLD << WHITE << "  MAIN MENU                                   " << RESET << CYAN << "│\n";
    cout << "├──────────────────────────────────────────────┤\n";
    cout << "│  " << BOLD << WHITE << "[1]" << RESET << " Add Password                            " << CYAN << "│\n";
    cout << "│  " << BOLD << WHITE << "[2]" << RESET << " View All Services (Masked)              " << CYAN << "│\n";
    cout << "│  " << BOLD << WHITE << "[3]" << RESET << " Unlock Password (Specific / All)        " << CYAN << "│\n";
    cout << "│  " << BOLD << WHITE << "[4]" << RESET << " Delete Password                         " << CYAN << "│\n";
    cout << "│  " << BOLD << WHITE << "[5]" << RESET << " Undo Last Delete                        " << CYAN << "│\n";
    cout << "│  " << BOLD << WHITE << "[6]" << RESET << " Check Password Reuse Risk               " << CYAN << "│\n";
    cout << "│  " << BOLD << WHITE << "[7]" << RESET << " View Audit Log                          " << CYAN << "│\n";
    cout << "│  " << BOLD << WHITE << "[8]" << RESET << " Password Similarity Check               " << CYAN << "│\n";
    cout << "│  " << BOLD << RED   << "[9]" << RESET << " Exit & Lock Vault                       " << CYAN << "│\n";
    cout << "└──────────────────────────────────────────────┘\n" << RESET;
    cout << "\n" << BOLD << "  ❯ Choice: " << RESET;
}

void printStatus(string tag, string color, string msg) {
    cout << "\n  " << color << BOLD << "[" << tag << "]" << RESET << " " << msg << "\n";
}

// Keeps BST and Hash Table synchronized with the primary list after mutations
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

    clearScreen();
    printBanner();

    try {
        if (!loadVault(masterKey)) {
            cout << "\n" << YELLOW << "  First-time setup detected." << RESET << "\n";
            while (masterKey.empty()) {
                string firstKey = readMaskedPassword("  ❯ Create your Master Key: ");
                if (firstKey.empty()) {
                    printStatus("ERR", RED, "Master Key cannot be empty. Try again.");
                    continue;
                }
                string confirmKey = readMaskedPassword("  ❯ Confirm Master Key    : ");
                if (firstKey != confirmKey) {
                    printStatus("ERR", RED, "Master Keys do not match. Try again.");
                    continue;
                }
                masterKey = firstKey;
            }
            saveVault(masterKey);
            enqueueAuditLog("Created new Master Key.");
            printStatus("OK", GREEN, "Master Key initialized locally.");
            pausePrompt();
        } else {
            enqueueAuditLog("Vault unlocked with Master Key.");
            printStatus("OK", GREEN, "Vault unlocked successfully.");
            pausePrompt();
        }
    } catch (const exception &e) {
        printStatus("CRITICAL", RED, string("Startup failed: ") + e.what());
        return 1;
    }

    int choice = 0;
    do {
        clearScreen();
        printBanner();
        printMenu();

        if (!readIntSafe(choice)) {
            printStatus("ERR", RED, "Please enter a valid number (1-9).");
            pausePrompt();
            continue;
        }

        cout << "\n" << DIM << "────────────────────────────────────────────────" << RESET << "\n";

        switch (choice) {
            case 1: {
                Credential cred;

                cout << BOLD << "  ADD CREDENTIAL\n" << RESET;
                cout << "  Service Name   : ";
                cin >> cred.service;
                clearInputStream();

                // '|' separates fields in vaultx_data.txt, so it would corrupt the saved record
                if (cred.service.find('|') != string::npos) {
                    printStatus("INVALID", RED, "Service name cannot contain the '|' character.");
                    cout << "  " << DIM << "It is used as a separator in the vault file. Try again without it."
                         << RESET << "\n";
                    break;
                }

                // Reject duplicates up front so the user isn't asked for a password first
                Credential existing;
                if (searchHash(cred.service, existing)) {
                    printStatus("DUPLICATE", RED,
                        "A credential for '" + cred.service + "' already exists (username: "
                        + existing.username + ").");
                    cout << "  " << DIM << "Use [4] Delete Password first if you want to replace it."
                         << RESET << "\n";
                    break;
                }

                cout << "  Username/Email : ";
                cin >> cred.username;
                clearInputStream();

                if (cred.username.find('|') != string::npos) {
                    printStatus("INVALID", RED, "Username/Email cannot contain the '|' character.");
                    cout << "  " << DIM << "It is used as a separator in the vault file. Try again without it."
                         << RESET << "\n";
                    break;
                }

                string plainPass = readMaskedPassword("  Password       : ");
                string confirmPass = readMaskedPassword("  Confirm Pass   : ");

                if (cred.service.empty() || cred.username.empty() || plainPass.empty() || confirmPass.empty()) {
                    printStatus("ERR", RED, "Service name, username, and password are required.");
                    break;
                }

                if (plainPass != confirmPass) {
                    printStatus("ERR", RED, "Passwords do not match. Credential was not saved.");
                    break;
                }

                try {
                    cred.encryptedPass = xorCipher(plainPass, masterKey);
                    insertEndList(cred);
                    insertBST(cred);
                    insertHash(cred);
                    saveVault(masterKey);
                    enqueueAuditLog("Added credential for " + cred.service);
                    printStatus("OK", GREEN, "Stored securely for " + cred.service + ".");
                } catch (const exception &e) {
                    printStatus("ERR", RED, string("Could not encrypt or store: ") + e.what());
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
                cout << BOLD << "  UNLOCK PASSWORD\n" << RESET;
                cout << "  [1] Specific Service Name\n";
                cout << "  [2] All Stored Passwords\n";
                cout << "\n" << BOLD << "  ❯ Option: " << RESET;

                if (!readIntSafe(viewMode)) {
                    printStatus("ERR", RED, "Please enter 1 or 2.");
                    break;
                }

                if (viewMode == 1) {
                    string srv;
                    cout << "\n  Service Name : ";
                    cin >> srv;
                    clearInputStream();

                    Credential found;
                    if (!searchHash(srv, found)) {
                        printStatus("NOT FOUND", YELLOW, "No entry for " + srv + ".");
                        break;
                    }

                    cout << "  Username     : " << found.username << "\n";
                    string keyCheck = readMaskedPassword("  Master Key   : ");

                    if (keyCheck != masterKey) {
                        printStatus("DENIED", RED, "Invalid Master Key.");
                        enqueueAuditLog("Failed unlock attempt on " + srv);
                        break;
                    }

                    try {
                        cout << "\n  " << GREEN << BOLD << "Password     : " << RESET
                             << WHITE << xorCipher(found.encryptedPass, masterKey) << RESET << "\n";
                        enqueueAuditLog("Unlocked password for " + srv);
                    } catch (const exception &e) {
                        printStatus("ERR", RED, string("Failed to decrypt: ") + e.what());
                    }
                } else if (viewMode == 2) {
                    string keyCheck = readMaskedPassword("\n  Master Key   : ");

                    if (keyCheck != masterKey) {
                        printStatus("DENIED", RED, "Invalid Master Key.");
                        enqueueAuditLog("Failed unlock attempt for all passwords.");
                        break;
                    }

                    displayAllUnlockedBST(masterKey);
                    enqueueAuditLog("Unlocked all stored passwords.");
                } else {
                    printStatus("ERR", RED, "Invalid option. Choose 1 or 2.");
                }
                break;
            }
            case 4: {
                string srv;
                cout << BOLD << "  DELETE CREDENTIAL\n" << RESET;
                cout << "  Service Name : ";
                cin >> srv;
                clearInputStream();

                Credential removed;
                if (!deleteByService(srv, removed)) {
                    printStatus("NOT FOUND", YELLOW, "Service '" + srv + "' not in vault.");
                    break;
                }

                pushUndoStack(removed);
                syncAllIndexes();
                saveVault(masterKey);
                enqueueAuditLog("Deleted " + srv);
                printStatus("DELETED", YELLOW, "Removed '" + srv + "' (available for undo).");
                break;
            }
            case 5: {
                Credential restored;
                if (!popUndoStack(restored)) {
                    printStatus("EMPTY", YELLOW, "Nothing to undo.");
                    break;
                }

                // A new entry with the same name was added after the delete:
                // keep the deleted one on the undo stack instead of creating a duplicate
                Credential existing;
                if (searchHash(restored.service, existing)) {
                    pushUndoStack(restored);
                    printStatus("DUPLICATE", RED,
                        "Cannot restore '" + restored.service + "': a credential with that name already exists.");
                    cout << "  " << DIM << "Delete the current '" << restored.service
                         << "' first, then undo again." << RESET << "\n";
                    break;
                }

                insertEndList(restored);
                syncAllIndexes();
                saveVault(masterKey);
                enqueueAuditLog("Restored " + restored.service);
                printStatus("RESTORED", GREEN, "Recovered '" + restored.service + "'.");
                break;
            }
            case 6: {
                string srv;
                cout << BOLD << "  PASSWORD REUSE CHECK\n" << RESET;
                cout << "  Service Name : ";
                cin >> srv;
                clearInputStream();

                analyzePasswordReuseDFS(srv);
                enqueueAuditLog("Checked password reuse for " + srv);
                break;
            }
            case 7: {
                displayAuditLogs();
                break;
            }
            case 8: {
                generateSecurityMST(masterKey);
                enqueueAuditLog("Ran password similarity check.");
                break;
            }
            case 9: {
                cout << "\n" << CYAN << "  Locking VaultX... Goodbye.\n\n" << RESET;
                break;
            }
            default: {
                printStatus("ERR", RED, "Invalid choice. Select between 1 and 9.");
            }
        }

        if (choice != 9) {
            pausePrompt();
        }
    } while (choice != 9);

    return 0;
}
