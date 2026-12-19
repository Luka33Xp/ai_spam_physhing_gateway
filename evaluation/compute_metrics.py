"""Reproduce precision, recall, macro F1 and per-class False Alarm Rate
from the held-out test predictions.

FAR = FP / (FP + TN), where FP counts safe messages assigned to a threat
category and TN counts safe messages correctly delivered.
"""

from sklearn.metrics import confusion_matrix, classification_report

labels = ["Safe", "Spam-No Phishing", "Phishing-No Spam", "Spam-Phishing"]


def report(y_true, y_pred):
    # y_true, y_pred : lists of category labels for the 5,000 test messages
    cm = confusion_matrix(y_true, y_pred, labels=labels)
    print(classification_report(y_true, y_pred, labels=labels, digits=4))

    # Per-class False Alarm Rate = FP / (FP + TN)
    total = cm.sum()
    for i, name in enumerate(labels):
        FP = cm[:, i].sum() - cm[i, i]          # predicted i but not truly i
        FN = cm[i, :].sum() - cm[i, i]          # truly i but predicted otherwise
        TP = cm[i, i]
        TN = total - TP - FP - FN
        far = FP / (FP + TN) if (FP + TN) else 0.0
        print(f"{name:18s} FAR = {far*100:.2f}%")


if __name__ == "__main__":
    # TODO: load y_true and y_pred from the held-out prediction export, then:
    # report(y_true, y_pred)
    raise SystemExit("Load the held-out predictions first (see TODO in this file).")
