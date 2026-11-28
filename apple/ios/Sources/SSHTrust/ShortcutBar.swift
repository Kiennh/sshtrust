import SSHTrustiOSCore
import SwiftTerm
import UIKit

/// Thanh phím tắt phía trên bàn phím (thay `TerminalAccessory` mặc định của SwiftTerm), dựng từ danh sách nút người dùng cấu hình.
/// Cuộn ngang. Ctrl/Alt là nút "dính" (sáng khi bật, tự tắt sau phím kế tiếp nhờ thông báo của SwiftTerm). Mũi tên, trang, xóa lặp khi giữ.
final class ShortcutBar: UIInputView, UIInputViewAudioFeedback {
    var onAction: ((ShortcutAction) -> Void)?
    /// Trạng thái Ctrl/Alt dính hiện tại (đọc từ TerminalView).
    var stickyState: (() -> (ctrl: Bool, alt: Bool))?

    private let scroll = UIScrollView()
    private let stack = UIStackView()
    private var buttons: [(ShortcutAction, UIButton)] = []
    private var observers: [NSObjectProtocol] = []

    init(width: CGFloat) {
        super.init(frame: CGRect(x: 0, y: 0, width: width, height: 44), inputViewStyle: .keyboard)
        allowsSelfSizing = true
        scroll.showsHorizontalScrollIndicator = false
        scroll.translatesAutoresizingMaskIntoConstraints = false
        stack.axis = .horizontal
        stack.spacing = 6
        stack.alignment = .center
        stack.translatesAutoresizingMaskIntoConstraints = false
        addSubview(scroll)
        scroll.addSubview(stack)
        NSLayoutConstraint.activate([
            scroll.leadingAnchor.constraint(equalTo: leadingAnchor),
            scroll.trailingAnchor.constraint(equalTo: trailingAnchor),
            scroll.topAnchor.constraint(equalTo: topAnchor),
            scroll.bottomAnchor.constraint(equalTo: bottomAnchor),
            stack.leadingAnchor.constraint(equalTo: scroll.contentLayoutGuide.leadingAnchor, constant: 8),
            stack.trailingAnchor.constraint(equalTo: scroll.contentLayoutGuide.trailingAnchor, constant: -8),
            stack.topAnchor.constraint(equalTo: scroll.contentLayoutGuide.topAnchor),
            stack.bottomAnchor.constraint(equalTo: scroll.contentLayoutGuide.bottomAnchor),
            stack.heightAnchor.constraint(equalTo: scroll.frameLayoutGuide.heightAnchor),
        ])
        // SwiftTerm báo khi tự tắt Ctrl/Alt dính sau một phím.
        for name in [Notification.Name.terminalViewControlModifierReset, Notification.Name.terminalViewMetaModifierReset] {
            observers.append(NotificationCenter.default.addObserver(forName: name, object: nil, queue: .main) { [weak self] _ in
                self?.refreshSticky()
            })
        }
    }

    required init?(coder: NSCoder) { fatalError("init(coder:) has not been implemented") }

    deinit { observers.forEach { NotificationCenter.default.removeObserver($0) } }

    override var intrinsicContentSize: CGSize { CGSize(width: UIView.noIntrinsicMetric, height: 44) }

    func reload(_ shortcuts: [KeyShortcut]) {
        buttons.forEach { $0.1.removeFromSuperview() }
        buttons.removeAll()
        for s in shortcuts {
            let b = RepeatButton(action: s.action)
            var cfg = UIButton.Configuration.gray()
            cfg.attributedTitle = AttributedString(s.label, attributes: AttributeContainer([.font: UIFont.monospacedSystemFont(ofSize: 15, weight: .medium)]))
            cfg.contentInsets = NSDirectionalEdgeInsets(top: 7, leading: 11, bottom: 7, trailing: 11)
            cfg.cornerStyle = .medium
            b.configuration = cfg
            b.configurationUpdateHandler = { btn in
                var c = btn.configuration
                c?.baseBackgroundColor = btn.isSelected ? .systemBlue : .systemGray5
                c?.baseForegroundColor = btn.isSelected ? .white : .label
                btn.configuration = c
            }
            b.accessibilityLabel = s.action.summary
            b.fire = { [weak self] a in
                UIDevice.current.playInputClick()
                self?.onAction?(a)
                self?.refreshSticky()
            }
            stack.addArrangedSubview(b)
            buttons.append((s.action, b))
        }
        refreshSticky()
    }

    func refreshSticky() {
        let st: (ctrl: Bool, alt: Bool) = stickyState?() ?? (false, false)
        for (a, b) in buttons {
            switch a {
            case .toggleCtrl: b.isSelected = st.ctrl
            case .toggleAlt: b.isSelected = st.alt
            default: break
            }
        }
    }

    var enableInputClicksWhenVisible: Bool { true }
}

/// Nút gọi `fire` một lần khi bấm; với phím lặp được (mũi tên, trang, xóa) thì giữ > 0.45 giây sẽ lặp mỗi 0.08 giây.
private final class RepeatButton: UIButton {
    let action: ShortcutAction
    var fire: ((ShortcutAction) -> Void)?
    private var delay: Timer?
    private var ticker: Timer?
    private var repeated = false

    init(action: ShortcutAction) {
        self.action = action
        super.init(frame: .zero)
        addTarget(self, action: #selector(down), for: .touchDown)
        addTarget(self, action: #selector(up), for: .touchUpInside)
        addTarget(self, action: #selector(cancel), for: [.touchUpOutside, .touchCancel, .touchDragExit])
    }

    required init?(coder: NSCoder) { fatalError("init(coder:) has not been implemented") }

    private var repeatable: Bool {
        guard case .key(let k) = action else { return false }
        switch k {
        case .up, .down, .left, .right, .pageUp, .pageDown, .backspace, .delete: return true
        default: return false
        }
    }

    @objc private func down() {
        repeated = false
        guard repeatable else { return }
        delay = Timer.scheduledTimer(withTimeInterval: 0.45, repeats: false) { [weak self] _ in
            guard let self else { return }
            self.repeated = true
            self.fire?(self.action)
            self.ticker = Timer.scheduledTimer(withTimeInterval: 0.08, repeats: true) { [weak self] _ in
                guard let self else { return }
                self.fire?(self.action)
            }
        }
    }

    @objc private func up() {
        let wasRepeating = repeated
        stop()
        if !wasRepeating { fire?(action) }
    }

    @objc private func cancel() { stop() }

    private func stop() {
        delay?.invalidate(); ticker?.invalidate(); delay = nil; ticker = nil
    }

    override func removeFromSuperview() { stop(); super.removeFromSuperview() }
}
