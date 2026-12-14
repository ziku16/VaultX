#include <string>
using namespace std;

struct Credential {
    string service;
    string username;
    string encryptedPass;
};

// DS 4: Dynamic Stack (LIFO) supporting undo of deleted credentials.
struct StackNode {
    Credential data;
    StackNode *link;
};

static StackNode *stackHead = NULL;

bool isUndoStackEmpty() {
    return (stackHead == NULL);
}

void pushUndoStack(Credential cred) {
    StackNode *temp = new StackNode;
    temp->data = cred;
    temp->link = stackHead;
    stackHead = temp;
}

bool popUndoStack(Credential &outCred) {
    if (stackHead == NULL) {
        return false;
    }
    StackNode *temp = stackHead;
    outCred = temp->data;
    stackHead = temp->link;
    delete temp;
    return true;
}
