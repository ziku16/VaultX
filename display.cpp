// display.cpp
// Helper functions that draw boxes, lines and tables with plain characters
// ( + - = | ) so the menu and results look neat in the terminal.

#include <iostream>
#include <string>
using namespace std;

const int BOX_WIDTH = 62;          // total width of every box and table
const int COLUMN_1_WIDTH = 16;     // table column widths (they add up to fit BOX_WIDTH)
const int COLUMN_2_WIDTH = 20;
const int COLUMN_3_WIDTH = 16;

// Adds spaces to the end of text until it is 'width' characters long
string padRight(string text, int width) {
    while ((int)text.length() < width) {
        text = text + " ";
    }
    return text;
}

// Prints a border like  +----------+  or  +==========+
void printLine(char symbol) {
    cout << "+";
    for (int i = 0; i < BOX_WIDTH - 2; i++) {
        cout << symbol;
    }
    cout << "+\n";
}

// Prints one line of text inside the box:  | text       |
void printBoxText(string text) {
    cout << "| " << padRight(text, BOX_WIDTH - 4) << " |\n";
}

// Prints text in the middle of the box
void printBoxCentered(string text) {
    int space = BOX_WIDTH - 4 - (int)text.length();
    int left = space / 2;
    string centered = "";
    for (int i = 0; i < left; i++) {
        centered = centered + " ";
    }
    printBoxText(centered + text);
}

// Big title with = borders (used for the program name)
void printTitle(string title) {
    printLine('=');
    printBoxCentered(title);
    printLine('=');
}

// Smaller heading with - borders (used at the start of each menu option)
void printSection(string title) {
    cout << "\n";
    printLine('-');
    printBoxCentered(title);
    printLine('-');
}

// Prints a table border like  +--------+----------+--------+
void printTableBorder() {
    cout << "+" << string(COLUMN_1_WIDTH + 2, '-')
         << "+" << string(COLUMN_2_WIDTH + 2, '-')
         << "+" << string(COLUMN_3_WIDTH + 2, '-') << "+\n";
}

// Prints one table row with 3 columns:  | a      | b        | c      |
void printTableRow(string col1, string col2, string col3) {
    cout << "| " << padRight(col1, COLUMN_1_WIDTH)
         << " | " << padRight(col2, COLUMN_2_WIDTH)
         << " | " << padRight(col3, COLUMN_3_WIDTH) << " |\n";
}

// Prints a table header (border, column names, border)
void printTableHeader(string col1, string col2, string col3) {
    printTableBorder();
    printTableRow(col1, col2, col3);
    printTableBorder();
}
