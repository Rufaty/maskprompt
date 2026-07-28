// background.js - routes the keyboard command to the active tab.
chrome.commands.onCommand.addListener(async function (command) {
  if (command !== "mask-composer") return;
  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (tab && tab.id) chrome.tabs.sendMessage(tab.id, { type: "maskComposer" });
  } catch (e) {
    // no active tab, nothing to do
  }
});
