// graph.cpp
// Graph (adjacency matrix) - every service is a vertex.
// Part 1: DFS finds all services that share the same password.
// Part 2: Prim's algorithm (Minimum Spanning Tree) shows how similar passwords are.

#include <iostream>
#include <string>
using namespace std;

const int MAX_CREDENTIALS = 100;

struct Credential {
    string service;
    string username;
    string encryptedPassword;
};

int copyListToArray(Credential arr[]);        // from linked_list.cpp
string xorEncrypt(string text, string key);   // from encryption.cpp
// from display.cpp
void printTableHeader(string col1, string col2, string col3);
void printTableRow(string col1, string col2, string col3);
void printTableBorder();

Credential services[MAX_CREDENTIALS];         // the vertices
int serviceCount = 0;
int graph[MAX_CREDENTIALS][MAX_CREDENTIALS];  // the edges (adjacency matrix)
bool visited[MAX_CREDENTIALS];

// ---------------- Part 1: Password reuse (DFS) ----------------
// Two services are connected (edge = 1) if they have the same password.
// Same password + same key = same encrypted text, so we can compare encrypted text.

void dfs(int v, int &sharedCount) {
    visited[v] = true;
    for (int i = 0; i < serviceCount; i++) {
        if (graph[v][i] == 1 && !visited[i]) {
            cout << "   |-- " << services[i].service << "\n";
            sharedCount++;
            dfs(i, sharedCount);
        }
    }
}

void checkPasswordReuse(string serviceName) {
    serviceCount = copyListToArray(services);

    int start = -1;
    for (int i = 0; i < serviceCount; i++) {
        visited[i] = false;
        if (services[i].service == serviceName) {
            start = i;
        }
        for (int j = 0; j < serviceCount; j++) {
            if (i != j && services[i].encryptedPassword == services[j].encryptedPassword) {
                graph[i][j] = 1;
            } else {
                graph[i][j] = 0;
            }
        }
    }

    if (start == -1) {
        cout << "[ERROR] Service '" << serviceName << "' was not found.\n";
        return;
    }

    cout << "Services using the same password as " << serviceName << ":\n";
    cout << "   " << serviceName << "\n";
    int sharedCount = 0;
    dfs(start, sharedCount);

    if (sharedCount == 0) {
        cout << "   (none)\n";
        cout << "[OK]    This password is unique.\n";
    } else {
        cout << "[WARN]  " << sharedCount << " other service(s) share this password!\n";
    }
}

// ---------------- Part 2: Password similarity (Prim's MST) ----------------
// Edge weight between two passwords:
//   1 = exactly the same
//   2 = same first 3 or last 3 characters
//   3 = different

int similarityWeight(string a, string b) {
    if (a == b) {
        return 1;
    }
    if (a.length() >= 3 && b.length() >= 3) {
        string aStart = a.substr(0, 3);
        string bStart = b.substr(0, 3);
        string aEnd = a.substr(a.length() - 3);
        string bEnd = b.substr(b.length() - 3);
        if (aStart == bStart || aEnd == bEnd) {
            return 2;
        }
    }
    return 3;
}

void showPasswordSimilarity(string masterKey) {
    serviceCount = copyListToArray(services);
    if (serviceCount < 2) {
        cout << "[INFO]  Add at least 2 services first.\n";
        return;
    }

    // Decrypt the passwords so we can compare them
    string plain[MAX_CREDENTIALS];
    for (int i = 0; i < serviceCount; i++) {
        plain[i] = xorEncrypt(services[i].encryptedPassword, masterKey);
    }

    // Build the weighted graph (every service connects to every other one)
    for (int i = 0; i < serviceCount; i++) {
        for (int j = 0; j < serviceCount; j++) {
            if (i == j) {
                graph[i][j] = 0;
            } else {
                graph[i][j] = similarityWeight(plain[i], plain[j]);
            }
        }
    }

    // Prim's algorithm
    int parent[MAX_CREDENTIALS];     // which vertex connects this one to the tree
    int minWeight[MAX_CREDENTIALS];  // cheapest edge found so far
    bool inTree[MAX_CREDENTIALS];

    for (int i = 0; i < serviceCount; i++) {
        parent[i] = -1;
        minWeight[i] = 1000;   // bigger than any real weight
        inTree[i] = false;
    }
    minWeight[0] = 0;   // start from the first service

    for (int count = 0; count < serviceCount; count++) {
        // Pick the vertex not in the tree with the smallest weight
        int u = -1;
        for (int v = 0; v < serviceCount; v++) {
            if (!inTree[v] && (u == -1 || minWeight[v] < minWeight[u])) {
                u = v;
            }
        }
        inTree[u] = true;

        // Update the weights of its neighbours
        for (int v = 0; v < serviceCount; v++) {
            if (!inTree[v] && graph[u][v] < minWeight[v]) {
                minWeight[v] = graph[u][v];
                parent[v] = u;
            }
        }
    }

    cout << "Minimum Spanning Tree of password similarity:\n";
    printTableHeader("Service 1", "Service 2", "Weight / Risk");
    int total = 0;
    for (int i = 1; i < serviceCount; i++) {
        int w = graph[i][parent[i]];
        total = total + w;
        string risk;
        if (w == 1) {
            risk = "1 - SAME";
        } else if (w == 2) {
            risk = "2 - SIMILAR";
        } else {
            risk = "3 - DIFFERENT";
        }
        printTableRow(services[parent[i]].service, services[i].service, risk);
    }
    printTableBorder();
    cout << "Total weight: " << total << "  (lower total = more similar passwords)\n";
    cout << "1 = same password (change one!), 2 = similar pattern (risky), 3 = different (good)\n";
}
