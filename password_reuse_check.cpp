#include <iostream>
#include <string>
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

// Undirected Graph (Adjacency Matrix) + DFS to detect shared passwords across services.
struct Vertex {
    string label;
    bool visited;
};

static Vertex* vertices[MAX_V];
static int adjMatrix[MAX_V][MAX_V];
static int vertexCount = 0;
static int dfsStack[MAX_V];
static int top = -1;

static void pushStack(int v) { dfsStack[++top] = v; }
static int popStack() { return dfsStack[top--]; }
static int peekStack() { return dfsStack[top]; }
static bool isStackEmpty() { return top == -1; }

static void resetGraph() {
    for (int i = 0; i < vertexCount; i++) {
        delete vertices[i];
        vertices[i] = NULL;
    }
    vertexCount = 0;
    top = -1;
    for (int i = 0; i < MAX_V; i++) {
        for (int j = 0; j < MAX_V; j++) {
            adjMatrix[i][j] = 0;
        }
    }
}

static bool addVertex(string label) {
    if (vertexCount >= MAX_V) {
        return false; // Graph matrix capacity reached
    }
    Vertex *v = new Vertex;
    v->label = label;
    v->visited = false;
    vertices[vertexCount++] = v;
    return true;
}

static void addEdge(int u, int v) {
    adjMatrix[u][v] = 1;
    adjMatrix[v][u] = 1;
}

static int getAdjUnvisited(int vIdx) {
    for (int i = 0; i < vertexCount; i++) {
        if (adjMatrix[vIdx][i] == 1 && vertices[i]->visited == false) {
            return i;
        }
    }
    return -1;
}

void analyzePasswordReuseDFS(string startService) {
    resetGraph();

    NodeView *snap = collectListSnapshot();
    if (snap == NULL) {
        cout << "\nVault is empty. Nothing to analyze.\n";
        return;
    }

    bool limitHit = false;
    NodeView *p = snap;
    while (p != NULL) {
        if (!addVertex(p->cred.service)) {
            limitHit = true;
            break;
        }
        p = p->next;
    }

    if (limitHit) {
        cout << "\n[NOTICE] Graph analysis capped at first " << MAX_V << " services.\n";
    }

    // Add edges between services that share the exact same encrypted password
    NodeView *outer = snap;
    int i = 0;
    while (outer != NULL && i < vertexCount) {
        NodeView *inner = outer->next;
        int j = i + 1;
        while (inner != NULL && j < vertexCount) {
            if (outer->cred.encryptedPass == inner->cred.encryptedPass) {
                addEdge(i, j);
            }
            inner = inner->next;
            j++;
        }
        outer = outer->next;
        i++;
    }

    int startIdx = -1;
    for (int k = 0; k < vertexCount; k++) {
        if (vertices[k]->label == startService) {
            startIdx = k;
            break;
        }
    }

    if (startIdx == -1) {
        cout << "\nService '" << startService << "' not found.\n";
        freeListSnapshot(snap);
        return;
    }

    cout << "\nPassword Reuse Risk Report\n";
    vertices[startIdx]->visited = true;
    cout << "  -> " << vertices[startIdx]->label << " (Source)\n";
    pushStack(startIdx);

    int exposed = 0;
    while (!isStackEmpty()) {
        int nextV = getAdjUnvisited(peekStack());
        if (nextV == -1) {
            popStack();
        } else {
            vertices[nextV]->visited = true;
            cout << "  -> [SHARED PASSWORD RISK] " << vertices[nextV]->label << "\n";
            exposed++;
            pushStack(nextV);
        }
    }

    if (exposed == 0) {
        cout << "  [SAFE] Unique password - no linked services.\n";
    }

    freeListSnapshot(snap);
}