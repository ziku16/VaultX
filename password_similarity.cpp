// Rates how similar stored passwords are and links services with a
// Minimum Spanning Tree (Prim's Algorithm) on an adjacency matrix.
#include <iostream>
#include <string>
#include <climits>
#include <stdexcept>
using namespace std;

#define MAX_V 50

struct Credential {
    string service;
    string username;
    string encryptedPass;
};

struct NodeView {
    Credential cred;
    NodeView *next;
};

NodeView* collectListSnapshot();
void freeListSnapshot(NodeView *head);
string xorCipher(string text, string key);

// Computes password similarity weight between two stored services:
// 1 = identical password, 2 = shared 3-char prefix/suffix, 3 = distinct passwords
static int computeSimilarityWeight(string p1, string p2) {
    if (p1 == p2) {
        return 1;
    }
    if (p1.length() >= 3 && p2.length() >= 3) {
        if (p1.substr(0, 3) == p2.substr(0, 3) ||
            p1.substr(p1.length() - 3) == p2.substr(p2.length() - 3)) {
            return 2;
        }
    }
    return 3;
}

// Finds the unvisited vertex with the minimum key value for Prim's MST.
static int minKeyVertex(int key[], bool mstSet[], int V) {
    int minVal = INT_MAX;
    int minIdx = -1;
    for (int v = 0; v < V; v++) {
        if (!mstSet[v] && key[v] < minVal) {
            minVal = key[v];
            minIdx = v;
        }
    }
    return minIdx;
}

// Builds and displays a Minimum Spanning Tree (Prim's Algorithm) across all vault services.
void generateSecurityMST(string masterKey) {
    NodeView *snap = collectListSnapshot();
    if (snap == NULL) {
        cout << "\nVault is empty. Add at least two services first.\n";
        return;
    }

    string labels[MAX_V];
    string plainPasses[MAX_V];
    int V = 0;

    NodeView *curr = snap;
    while (curr != NULL && V < MAX_V) {
        labels[V] = curr->cred.service;
        try {
            plainPasses[V] = xorCipher(curr->cred.encryptedPass, masterKey);
        } catch (const exception &e) {
            cout << "\n[ERROR] Could not inspect '" << curr->cred.service << "': " << e.what() << "\n";
            freeListSnapshot(snap);
            return;
        }
        V++;
        curr = curr->next;
    }
    freeListSnapshot(snap);

    if (V < 2) {
        cout << "\nAt least 2 services are required to build a dependency tree.\n";
        return;
    }

    int graph[MAX_V][MAX_V];
    for (int i = 0; i < V; i++) {
        for (int j = 0; j < V; j++) {
            if (i == j) {
                graph[i][j] = 0;
            } else {
                graph[i][j] = computeSimilarityWeight(plainPasses[i], plainPasses[j]);
            }
        }
    }

    int parent[MAX_V];
    int key[MAX_V];
    bool mstSet[MAX_V];

    for (int i = 0; i < V; i++) {
        key[i] = INT_MAX;
        mstSet[i] = false;
        parent[i] = -1;
    }

    key[0] = 0;

    for (int count = 0; count < V - 1; count++) {
        int u = minKeyVertex(key, mstSet, V);
        if (u == -1) break;
        mstSet[u] = true;

        for (int v = 0; v < V; v++) {
            if (graph[u][v] > 0 && !mstSet[v] && graph[u][v] < key[v]) {
                parent[v] = u;
                key[v] = graph[u][v];
            }
        }
    }

    cout << "\nVault Security Dependency Tree (Minimum Spanning Connections)\n";
    int totalWeight = 0;
    for (int i = 1; i < V; i++) {
        if (parent[i] != -1) {
            int w = graph[i][parent[i]];
            totalWeight += w;
            string riskTag = (w == 1) ? "CRITICAL: Exact Duplicate"
                           : (w == 2) ? "MODERATE: Shared Pattern"
                                      : "LOW: Unique Separation";
            cout << "  -> " << labels[parent[i]] << " <--> " << labels[i]
                 << " [Weight: " << w << " | " << riskTag << "]\n";
        }
    }
    cout << "Total Minimum Spanning Weight: " << totalWeight << "\n";
}
