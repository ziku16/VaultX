// main.cpp
// VaultX - a simple password manager (Data Structures project)
//
// Data structures used:
//   Linked List  -> stores all credentials                (linked_list.cpp)
//   BST          -> shows services in A-Z order           (bst.cpp)
//   Hash Table   -> finds a service quickly                (hash_table.cpp)
//   Stack        -> undo the last delete                   (stack.cpp)
//   Queue        -> activity log                           (queue.cpp)
//   Graph        -> password reuse (DFS) and similarity (Prim's MST)  (graph.cpp)
//
// Build: g++ *.cpp -o vaultx
// Run:   ./vaultx

#include <iostream>
#include <string>
#include <unistd.h>   // for getpass() (hides password typing) and isatty()
using namespace std;

const int MAX_CREDENTIALS = 100;

struct Credential {
    string service;
    string username;
    string encryptedPassword;   // the password is never stored as plain text
};

// encryption.cpp
string xorEncrypt(string text, string key);
// linked_list.cpp
void addToList(Credential c);
bool removeFromList(string service, Credential &removed);
int copyListToArray(Credential arr[]);
int getListCount();
void clearList();
// bst.cpp
void insertBST(Credential c);
void clearBST();
void showAllMasked();
void showAllUnlocked(string masterKey);
// hash_table.cpp
void insertHash(Credential c);
bool searchHash(string service, Credential &found);
void clearHashTable();
// stack.cpp
void pushUndo(Credential c);
bool popUndo(Credential &c);
// queue.cpp
void addLog(string message);
void showLog();
// graph.cpp
void checkPasswordReuse(string serviceName);
void showPasswordSimilarity(string masterKey);
// display.cpp
void printLine(char symbol);
void printBoxText(string text);
void printBoxCentered(string text);
void printTitle(string title);
void printSection(string title);
void printTableHeader(string col1, string col2, string col3);
void printTableRow(string col1, string col2, string col3);
void printTableBorder();
// file_handling.cpp
bool vaultFileExists();
bool checkMasterKey(string key);
void loadVault();
void saveVault(string key);

// ---------------- Input helpers ----------------

// Reads a whole line, so names can contain spaces
string readLine(string prompt) {
    string text;
    cout << prompt;
    getline(cin, text);
    return text;
}

// Reads a password without showing it on the screen
string readPassword(string prompt) {
    // getpass() only works with a real terminal.
    // If input comes from a file instead, just read a normal line.
    if (!isatty(STDIN_FILENO)) {
        return readLine(prompt);
    }
    cout << flush;   // make sure earlier output is printed before the prompt
    char *input = getpass(prompt.c_str());
    if (input == NULL) {
        return "";
    }
    return string(input);
}

// Reads the menu choice. Returns -1 if the user did not type a number.
int readChoice() {
    int choice;
    cin >> choice;
    if (cin.eof()) {
        return 9;   // input ended, so exit the program
    }
    if (cin.fail()) {
        cin.clear();
        cin.ignore(1000, '\n');
        return -1;
    }
    cin.ignore(1000, '\n');   // remove the Enter key left after the number
    return choice;
}

// '|' separates the fields in the vault file, so names cannot contain it
bool containsBar(string text) {
    for (int i = 0; i < (int)text.length(); i++) {
        if (text[i] == '|') {
            return true;
        }
    }
    return false;
}

// After the linked list changes, rebuild the BST and hash table from it
void rebuildBSTandHash() {
    clearBST();
    clearHashTable();
    Credential arr[MAX_CREDENTIALS];
    int count = copyListToArray(arr);
    for (int i = 0; i < count; i++) {
        insertBST(arr[i]);
        insertHash(arr[i]);
    }
}

// ---------------- Menu options ----------------

void showMenu() {
    cout << "\n";
    printLine('=');
    printBoxCentered("MAIN MENU");
    printLine('=');
    printBoxText(" 1. Add password            6. Check password reuse");
    printBoxText(" 2. View all services       7. View activity log");
    printBoxText(" 3. Show a password         8. Password similarity check");
    printBoxText(" 4. Delete password         9. Exit");
    printBoxText(" 5. Undo last delete");
    printLine('-');
    cout << ">> Enter choice: ";
}

void addCredential(string masterKey) {
    if (getListCount() >= MAX_CREDENTIALS) {
        cout << "[ERROR] Vault is full (maximum " << MAX_CREDENTIALS << " services).\n";
        return;
    }

    Credential c;
    c.service = readLine("Service name: ");
    if (c.service == "") {
        cout << "[ERROR] Service name cannot be empty.\n";
        return;
    }
    if (containsBar(c.service)) {
        cout << "[ERROR] Service name cannot contain '|' (it is used as a separator in the vault file).\n";
        return;
    }

    // Check for a duplicate before asking for the rest
    Credential existing;
    if (searchHash(c.service, existing)) {
        cout << "[ERROR] '" << c.service << "' already exists (username: " << existing.username << ").\n";
        cout << "[TIP]   Delete it first (option 4) if you want to replace it.\n";
        return;
    }

    c.username = readLine("Username/Email: ");
    if (c.username == "") {
        cout << "[ERROR] Username cannot be empty.\n";
        return;
    }
    if (containsBar(c.username)) {
        cout << "[ERROR] Username cannot contain '|' (it is used as a separator in the vault file).\n";
        return;
    }

    string password = readPassword("Password: ");
    string confirm = readPassword("Confirm password: ");
    if (password == "") {
        cout << "[ERROR] Password cannot be empty.\n";
        return;
    }
    if (password != confirm) {
        cout << "[ERROR] Passwords do not match. Nothing was saved.\n";
        return;
    }

    c.encryptedPassword = xorEncrypt(password, masterKey);
    addToList(c);
    rebuildBSTandHash();
    saveVault(masterKey);
    addLog("Added " + c.service);
    cout << "[OK]    Saved password for " << c.service << ".\n";
}

void unlockPassword(string masterKey) {
    printBoxText(" 1. One service");
    printBoxText(" 2. All services");
    printLine('-');
    cout << ">> Enter choice: ";
    int option = readChoice();

    if (option == 1) {
        string service = readLine("Service name: ");
        Credential found;
        if (!searchHash(service, found)) {
            cout << "[ERROR] Service '" << service << "' was not found.\n";
            return;
        }
        // Ask for the master key again before showing a password
        if (readPassword("Enter master key again: ") != masterKey) {
            cout << "[ERROR] Wrong master key.\n";
            addLog("Failed attempt to show " + service);
            return;
        }
        cout << "\n";
        printTableHeader("Service", "Username", "Password");
        printTableRow(found.service, found.username, xorEncrypt(found.encryptedPassword, masterKey));
        printTableBorder();
        addLog("Showed password for " + service);
    } else if (option == 2) {
        if (readPassword("Enter master key again: ") != masterKey) {
            cout << "[ERROR] Wrong master key.\n";
            addLog("Failed attempt to show all passwords");
            return;
        }
        showAllUnlocked(masterKey);
        addLog("Showed all passwords");
    } else {
        cout << "[ERROR] Please enter 1 or 2.\n";
    }
}

void deleteCredential(string masterKey) {
    string service = readLine("Service name to delete: ");
    Credential removed;
    if (!removeFromList(service, removed)) {
        cout << "[ERROR] Service '" << service << "' was not found.\n";
        return;
    }
    pushUndo(removed);
    rebuildBSTandHash();
    saveVault(masterKey);
    addLog("Deleted " + service);
    cout << "[OK]    Deleted " << service << ". (You can undo this with option 5.)\n";
}

void undoDelete(string masterKey) {
    Credential c;
    if (!popUndo(c)) {
        cout << "[INFO]  Nothing to undo.\n";
        return;
    }

    // Someone may have added a new service with the same name after deleting
    Credential existing;
    if (searchHash(c.service, existing)) {
        pushUndo(c);   // put it back so it is not lost
        cout << "[ERROR] Cannot restore '" << c.service << "' because a service with that name already exists.\n";
        cout << "[TIP]   Delete the current '" << c.service << "' first, then undo again.\n";
        return;
    }

    addToList(c);
    rebuildBSTandHash();
    saveVault(masterKey);
    addLog("Restored " + c.service);
    cout << "[OK]    Restored " << c.service << ".\n";
}

// ---------------- Main ----------------

int main() {
    string masterKey;
    printTitle("VaultX  -  Password Manager");
    printBoxText("");
    printBoxText("  Your passwords, encrypted and stored on this computer.");
    printBoxText("");
    printLine('=');

    if (!vaultFileExists()) {
        cout << "[INFO]  No vault found. Let's create one.\n";
        bool created = false;
        for (int attempt = 1; attempt <= 3 && !created; attempt++) {
            masterKey = readPassword("Create master key: ");
            string confirm = readPassword("Confirm master key: ");
            if (masterKey == "") {
                cout << "[ERROR] Master key cannot be empty.\n";
            } else if (masterKey != confirm) {
                cout << "[ERROR] Keys do not match. Try again.\n";
            } else {
                created = true;
            }
        }
        if (!created) {
            cout << "[ERROR] Too many failed attempts. Exiting.\n";
            return 1;
        }
        saveVault(masterKey);
        addLog("Created new vault");
        cout << "[OK]    Vault created.\n";
    } else {
        masterKey = readPassword("Enter master key: ");
        if (!checkMasterKey(masterKey)) {
            cout << "[ERROR] Wrong master key. Access denied.\n";
            return 1;
        }
        loadVault();
        rebuildBSTandHash();
        addLog("Unlocked vault");
        cout << "[OK]    Vault unlocked.\n";
    }

    int choice;
    do {
        showMenu();
        choice = readChoice();

        switch (choice) {
            case 1:
                printSection("ADD PASSWORD");
                addCredential(masterKey);
                break;
            case 2:
                printSection("ALL SERVICES");
                showAllMasked();
                addLog("Viewed all services");
                break;
            case 3:
                printSection("SHOW A PASSWORD");
                unlockPassword(masterKey);
                break;
            case 4:
                printSection("DELETE PASSWORD");
                deleteCredential(masterKey);
                break;
            case 5:
                printSection("UNDO LAST DELETE");
                undoDelete(masterKey);
                break;
            case 6: {
                printSection("PASSWORD REUSE CHECK");
                string service = readLine("Service name: ");
                checkPasswordReuse(service);
                addLog("Checked password reuse for " + service);
                break;
            }
            case 7:
                printSection("ACTIVITY LOG");
                showLog();
                break;
            case 8:
                printSection("PASSWORD SIMILARITY CHECK");
                showPasswordSimilarity(masterKey);
                addLog("Ran password similarity check");
                break;
            case 9:
                cout << "\n";
                printTitle("Vault locked. Goodbye!");
                break;
            default:
                cout << "\n[ERROR] Please enter a number from 1 to 9.\n";
        }
    } while (choice != 9);

    // Free the memory used by the data structures
    clearList();
    clearBST();
    clearHashTable();
    return 0;
}
