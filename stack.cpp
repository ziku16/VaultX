// stack.cpp
// Stack (LIFO) - remembers deleted credentials so they can be undone.
// The last thing deleted is the first thing restored.

#include <string>
using namespace std;

struct Credential {
    string service;
    string username;
    string encryptedPassword;
};

struct StackNode {
    Credential data;
    StackNode *next;
};

StackNode *stackTop = NULL;

void pushUndo(Credential c) {
    StackNode *newNode = new StackNode;
    newNode->data = c;
    newNode->next = stackTop;
    stackTop = newNode;
}

// Returns false if the stack is empty
bool popUndo(Credential &c) {
    if (stackTop == NULL) {
        return false;
    }
    StackNode *temp = stackTop;
    c = temp->data;
    stackTop = stackTop->next;
    delete temp;
    return true;
}
