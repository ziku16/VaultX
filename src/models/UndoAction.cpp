#include "models/UndoAction.hpp"

namespace vaultx {

std::string_view undo_operation_name(UndoOperation operation) noexcept {
    switch (operation) {
        case UndoOperation::Add:
            return "add";
        case UndoOperation::Update:
            return "update";
        case UndoOperation::Delete:
            return "delete";
    }
    return "unknown";
}

}  // namespace vaultx
