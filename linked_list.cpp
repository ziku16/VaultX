// linked_list.cpp
// Singly Linked List - this is the main storage for all credentials.
// Every other data structure is rebuilt from this list.

#include <string>
using namespace std;

const int MAX_CREDENTIALS = 100;

struct Credential {
    string service;
    string username;
    string encryptedPassword;
};

struct ListNode {
    Credential data;
    ListNode *next;
};

ListNode *listHead = NULL;

// Adds a credential at the end of the list
void addToList(Credential c) {
    ListNode *newNode = new ListNode;
    newNode->data = c;
    newNode->next = NULL;

    if (listHead == NULL) {
        listHead = newNode;
        return;
    }

    ListNode *temp = listHead;
    while (temp->next != NULL) {
        temp = temp->next;
    }
    temp->next = newNode;
}

// Removes the credential with this service name.
// The removed credential is copied into 'removed' so it can be undone later.
bool removeFromList(string service, Credential &removed) {
    if (listHead == NULL) {
        return false;
    }

    // Case 1: the node to delete is the first node
    if (listHead->data.service == service) {
        removed = listHead->data;
        ListNode *temp = listHead;
        listHead = listHead->next;
        delete temp;
        return true;
    }

    // Case 2: the node is somewhere after the first node
    ListNode *prev = listHead;
    ListNode *curr = listHead->next;
    while (curr != NULL) {
        if (curr->data.service == service) {
            removed = curr->data;
            prev->next = curr->next;
            delete curr;
            return true;
        }
        prev = curr;
        curr = curr->next;
    }

    return false;
}

// Returns true if a service with this name is already in the list
bool isInList(string service) {
    ListNode *temp = listHead;
    while (temp != NULL) {
        if (temp->data.service == service) {
            return true;
        }
        temp = temp->next;
    }
    return false;
}

int getListCount() {
    int count = 0;
    ListNode *temp = listHead;
    while (temp != NULL) {
        count++;
        temp = temp->next;
    }
    return count;
}

// Copies every credential into an array and returns how many were copied.
// Other files use this so they don't need to know how the list works.
int copyListToArray(Credential arr[]) {
    int count = 0;
    ListNode *temp = listHead;
    while (temp != NULL && count < MAX_CREDENTIALS) {
        arr[count] = temp->data;
        count++;
        temp = temp->next;
    }
    return count;
}

// Deletes every node to free memory
void clearList() {
    while (listHead != NULL) {
        ListNode *temp = listHead;
        listHead = listHead->next;
        delete temp;
    }
}
