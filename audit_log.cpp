#include <iostream>
#include <string>
using namespace std;

struct QueueNode {
    string message;
    QueueNode *next;
};

// DS 5: Dynamic Queue (FIFO) recording chronological security events.
static QueueNode *qFront = NULL;
static QueueNode *qRear = NULL;

void enqueueAuditLog(string msg) {
    QueueNode *temp = new QueueNode;
    temp->message = msg;
    temp->next = NULL;

    if (qFront == NULL) {
        qFront = qRear = temp;
    } else {
        qRear->next = temp;
        qRear = temp;
    }
}

void displayAuditLogs() {
    if (qFront == NULL) {
        cout << "\n[Audit log is empty]\n";
        return;
    }
    cout << "\nVaultX Security Audit Log (FIFO)\n";
    QueueNode *temp = qFront;
    int idx = 1;
    while (temp != NULL) {
        cout << idx++ << ". " << temp->message << "\n";
        temp = temp->next;
    }
}
