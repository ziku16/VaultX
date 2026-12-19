// queue.cpp
// Queue (FIFO) - activity log. Messages are shown in the order they happened.

#include <iostream>
#include <string>
using namespace std;

// from display.cpp
void printLine(char symbol);
void printBoxText(string text);

struct QueueNode {
    string message;
    QueueNode *next;
};

QueueNode *queueFront = NULL;
QueueNode *queueRear = NULL;

// Enqueue: add a message at the rear
void addLog(string message) {
    QueueNode *newNode = new QueueNode;
    newNode->message = message;
    newNode->next = NULL;

    if (queueRear == NULL) {
        queueFront = newNode;
        queueRear = newNode;
    } else {
        queueRear->next = newNode;
        queueRear = newNode;
    }
}

// Prints every message from front to rear
void showLog() {
    if (queueFront == NULL) {
        cout << "[INFO]  Activity log is empty.\n";
        return;
    }
    printBoxText("Oldest first:");
    printLine('-');
    QueueNode *temp = queueFront;
    int number = 1;
    while (temp != NULL) {
        printBoxText(to_string(number) + ". " + temp->message);
        number++;
        temp = temp->next;
    }
    printLine('-');
}
