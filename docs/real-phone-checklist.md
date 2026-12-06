# Real-phone checklist for the borrowed-phone page

Run this on an iPhone with Safari and an Android phone with Chrome before trusting a release. It takes about five minutes per phone. Browser automation cannot check these, because they depend on the phone's own app switcher, lock screen, and back-forward cache.

Set up a stamp with two main phones as usual, and use the phone under test as one borrowed phone. Open https://sibyl-helper.vercel.app in a private tab.

## On the check-code screen

1. Open the app switcher. The page preview shows the cover ("Hidden while you were away"), not the code.
2. Return to the browser. The cover is still there. Tap it: the code shows again.
3. Lock the screen and unlock it. The cover is there. Tap to continue.
4. Press and hold on the code. No copy menu or magnifier with the digits appears, and the digits cannot be selected.

## On the numbers screen

5. Repeat steps 1 to 4. The app switcher preview shows the cover, not the numbers.
6. Switch to another tab, then back. The cover is there.
7. Take a screenshot with the cover up. It shows only the cover.

## Leaving the page

8. With the numbers showing, tap the browser's back button, then forward. The page says "This phone was reset", not the numbers.
9. With the numbers showing, close the tab and reopen it from recently closed tabs. No numbers or code appear anywhere, including in the reopened page.
10. Finish a normal part ("I copied all 26"). The page says "Done. Return this phone." Close the tab, then check the browser history (in a normal tab test): the page address may appear, but no numbers or codes.

## Report

Note the phone model, OS version, browser version, and any step that showed a code or number when it should not. A failure on any step blocks the release.
