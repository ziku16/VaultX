#include <iostream>
#include <string>
using namespace std;

struct Credential {
    string service;
    string username;
    string encryptedPass;
};

// DS 1: Singly Linked List for dynamic, unlimited credential storage on the heap.
struct Nodetype {
    Credential data;
    Nodetype *next;
};

static Nodetype *first = NULL;
static Nodetype *last = NULL;

struct NodeView {
    Credential cred;
    NodeView *next;
};

NodeView* collectListSnapshot() {
    NodeView *sFirst = NULL, *sLast = NULL;
    Nodetype *p = first;
    while (p != NULL) {
        NodeView *n = new NodeView;
        n->cred = p->data;
        n->next = NULL;

        if (sFirst == NULL) {
            sFirst = sLast = n;
        } else {
            sLast->next = n;
            sLast = n;
        }
        p = p->next;
    }
    return sFirst;
}

void freeListSnapshot(NodeView *head) {
    while (head != NULL) {
        NodeView *temp = head;
        head = head->next;
        delete temp;
    }
}

void clearVaultList() {
    while (first != NULL) {
        Nodetype *p = first;
        first = first->next;
        delete p;
    }
    last = NULL;
}

void insertEndList(Credential cred) {
    Nodetype *p = new Nodetype;
    p->data = cred;
    p->next = NULL;

    if (first == NULL) {
        first = last = p;
    } else {
        last->next = p;
        last = p;
    }
}

// Returns true if a credential with this exact service name is already in the list.
bool existsInList(string srv) {
    Nodetype *p = first;
    while (p != NULL) {
        if (p->data.service == srv) {
            return true;
        }
        p = p->next;
    }
    return false;
}

bool deleteByService(string srv, Credential &removedCred) {
    Nodetype *q = first, *q1 = NULL;
    while (q != NULL && q->data.service != srv) {
        q1 = q;
        q = q->next;
    }

    if (q == NULL) {
        return false;
    }

    removedCred = q->data;

    if (q == first && q == last) {
        first = last = NULL;
    } else if (q == first) {
        first = first->next;
    } else if (q == last) {
        q1->next = NULL;
        last = q1;
    } else {
        q1->next = q->next;
    }

    delete q;
    return true;
}
